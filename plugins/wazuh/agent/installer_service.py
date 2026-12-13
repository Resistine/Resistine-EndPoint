"""
Wazuh Installer Service — Decoupled State Machine for macOS

Orchestrates download (public internet), install (admin consent), and
enrollment (VPN) as separate phases with independent network requirements.

Author: Resistine Team
Copyright (c) Resistine 2025
Licensed under the GNU General Public License v2 or later
"""

import os
import subprocess
import threading
import time

from utils import settings
from utils.logger import logger

from plugins.wazuh.config import WAZUH_VERSION
from plugins.wazuh.agent import api_enrollment
from plugins.wazuh.agent import enrollment as enrollment_tokens
from plugins.wazuh.agent.api_enrollment import EnrollmentError
from utils.i18n import get_text

# ---------------------------------------------------------------------------
# State constants
# ---------------------------------------------------------------------------
STATE_NOT_STARTED = "not_started"
STATE_DOWNLOADING = "downloading"
STATE_DOWNLOADED = "downloaded"
STATE_DOWNLOAD_FAILED = "download_failed"
STATE_INSTALLING = "installing"
STATE_INSTALL_FAILED = "install_failed"
STATE_INSTALLED = "installed"
STATE_ENROLLING = "enrolling"
STATE_ENROLL_FAILED = "enroll_failed"
STATE_READY = "ready"

_NAMESPACE = "wazuh"
_lock = threading.Lock()

# ---------------------------------------------------------------------------
# Cache path
# ---------------------------------------------------------------------------
_CACHE_DIR = os.path.join(
    os.path.expanduser("~/Library/Application Support/Resistine"), "cache"
)
_CACHED_PKG = os.path.join(_CACHE_DIR, "wazuh-agent.pkg")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def get_install_state() -> str:
    """Return current installer state for UI."""
    return settings.get(_NAMESPACE, "install_state", STATE_NOT_STARTED)


def get_failure_reason() -> str:
    """Return the last failure reason, or empty string."""
    return settings.get(_NAMESPACE, "failure_reason", "")


def ensure_download_started(force: bool = False):
    """Idempotent. Download if registered + not cached + not installed.

    Call from: login success, app startup. Thread-safe.

    ``force=True`` bypasses the auth-email gate — used when the user
    explicitly asks to install without being signed in (e.g. they imported
    a VPN config manually, or the Login plugin is uninstalled).
    """
    from plugins.wazuh.agent.wazuh_functions_darwin import is_agent_installed

    with _lock:
        state = get_install_state()

        # Already past download or currently downloading
        if state in (
            STATE_DOWNLOADING, STATE_DOWNLOADED, STATE_INSTALLING,
            STATE_INSTALLED, STATE_ENROLLING, STATE_READY,
        ):
            return

        # Agent already on disk
        if is_agent_installed():
            _set_state(STATE_INSTALLED)
            return

        # Not authenticated (check email rather than logged_in flag because
        # the download thread may start before logged_in is persisted).
        # Skipped on force — an explicit user request to install anyway.
        if not force and not settings.get("auth", "email", ""):
            return

        # Respect backoff on prior failure
        if state == STATE_DOWNLOAD_FAILED and not _backoff_elapsed():
            return

        # Version mismatch — invalidate cache
        cached_version = settings.get(_NAMESPACE, "pkg_cached_version", "")
        if cached_version and cached_version != WAZUH_VERSION:
            _delete_cached_pkg()

        # Already have a valid cached pkg
        if os.path.isfile(_CACHED_PKG) and verify_package(_CACHED_PKG):
            _set_state(STATE_DOWNLOADED)
            settings.set(_NAMESPACE, "pkg_cached_path", _CACHED_PKG)
            return

        _set_state(STATE_DOWNLOADING)

    # Download outside the lock (long-running I/O)
    _do_download()


def trigger_install(app) -> bool:
    """Called after user consent. Creates LaunchDaemon, bootstraps it.

    Returns True if daemon launched successfully.
    """
    from plugins.wazuh.agent.wazuh_functions_darwin import (
        _launch_postinstall,
        write_env_file,
    )

    with _lock:
        state = get_install_state()
        if state != STATE_DOWNLOADED:
            logger.warning(get_text("wazuh.agent.installer_service.installer_trigger_install_called_in", state=state))
            return False
        _set_state(STATE_INSTALLING)

    pkg_path = settings.get(_NAMESPACE, "pkg_cached_path", _CACHED_PKG)
    if not os.path.isfile(pkg_path):
        _fail(STATE_INSTALL_FAILED, "pkg_corrupted")
        return False

    # One wazuh-api request per install attempt: the token, the agent name
    # and the groups to enroll with (installer-enrollment-contract.md).
    try:
        grant = api_enrollment.begin()
    except EnrollmentError as e:
        _fail(STATE_INSTALL_FAILED, e.reason)
        return False
    # Not secret: kept so the confirm call can follow when polling finishes.
    settings.set(_NAMESPACE, "enroll_request_id", grant.request_id)

    if not write_env_file(grant.agent_name, grant.groups_csv):
        _confirm_and_fail("script_failed")
        return False

    token_file = enrollment_tokens.write_token_file()
    if not token_file:
        _confirm_and_fail("token_file_failed")
        return False

    # Always re-enroll so the manager records the current name + groups.
    # The postinstall script deletes the token file when it exits.
    launched, status_file = _launch_postinstall(
        pkg_path, grant.agent_name, grant.groups_csv, restore_keys=False,
        token_file=token_file,
    )
    if not launched:
        enrollment_tokens.remove_token_file(token_file)
        _confirm_and_fail("user_canceled")
        return False

    settings.set(_NAMESPACE, "enroll_agent_name", grant.agent_name)
    settings.set(_NAMESPACE, "install_status_file", status_file)
    return True


def poll_install_progress() -> dict:
    """Poll status file. Returns {finished, success, step, error, enrollment}."""
    from plugins.wazuh.agent.wazuh_functions_darwin import _poll_install_status

    status_file = settings.get(_NAMESPACE, "install_status_file", "")
    if not status_file:
        # No status file means install was never properly launched — fail the state
        # to break any polling loop.
        if get_install_state() == STATE_INSTALLING:
            _fail(STATE_INSTALL_FAILED, "no_status_file")
        return {"finished": True, "success": False, "step": "", "error": "no status file"}

    finished, success, details = _poll_install_status(status_file)

    if finished:
        if success:
            _install_succeeded(details)
            try:
                os.unlink(status_file)
            except OSError:
                pass
        else:
            error = details.get("error", "script_failed")
            _confirm_and_fail(error)
            try:
                os.unlink(status_file)
            except OSError:
                pass

    return {
        "finished": finished,
        "success": success,
        "step": details.get("step", ""),
        "error": details.get("error", ""),
        "enrollment": details.get("enrollment", ""),
    }


def check_and_advance():
    """State machine tick. Resume pending work. Call on app start."""
    from plugins.wazuh.agent.wazuh_functions_darwin import get_agent_status, is_agent_installed

    state = get_install_state()

    # If agent is on disk, advance to installed/ready
    if is_agent_installed():
        if state in (STATE_NOT_STARTED, STATE_DOWNLOADING, STATE_DOWNLOADED,
                     STATE_INSTALLING, STATE_INSTALL_FAILED):
            if get_agent_status() == "Running":
                _set_state(STATE_READY)
            else:
                _set_state(STATE_INSTALLED)
        return

    # Resume download if it was interrupted or failed with backoff elapsed
    if state in (STATE_NOT_STARTED, STATE_DOWNLOAD_FAILED, STATE_DOWNLOADING):
        ensure_download_started()
        return

    # If installing was interrupted (app quit), check status file
    if state == STATE_INSTALLING:
        result = poll_install_progress()
        if not result["finished"]:
            # Script may still be running (LaunchDaemon). Leave state alone.
            pass


def retry():
    """Manual retry. Reset backoff, restart current phase."""
    with _lock:
        settings.set(_NAMESPACE, "retry_count", 0)
        settings.set(_NAMESPACE, "last_attempt_ts", 0.0)
        state = get_install_state()

    if state in (STATE_DOWNLOAD_FAILED, STATE_NOT_STARTED):
        _delete_cached_pkg()
        _set_state(STATE_NOT_STARTED)
        ensure_download_started()
    elif state == STATE_INSTALL_FAILED:
        reason = get_failure_reason()
        if reason in ("signature_invalid", "pkg_corrupted"):
            _delete_cached_pkg()
            _set_state(STATE_NOT_STARTED)
            ensure_download_started()
        else:
            _set_state(STATE_DOWNLOADED)


def verify_package(pkg_path: str) -> bool:
    """Verify Apple Developer ID signature. Non-negotiable."""
    try:
        result = subprocess.run(
            ["pkgutil", "--check-signature", pkg_path],
            capture_output=True, text=True, timeout=30,
        )
        output = result.stdout
        if result.returncode != 0:
            logger.warning(f"[INSTALLER] pkgutil returned {result.returncode}")
            return False
        if "Developer ID Installer" not in output:
            logger.warning(get_text("wazuh.agent.installer_service.installer_package_missing_developer_id"))
            return False
        if "Wazuh" not in output:
            logger.warning(get_text("wazuh.agent.installer_service.installer_package_not_signed_by"))
            return False
        logger.info("[INSTALLER] Package signature verified")
        return True
    except Exception as e:
        logger.error(f"[INSTALLER] Signature verification failed: {e}")
        return False


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _set_state(state: str):
    """Persist state transition."""
    settings.set(_NAMESPACE, "install_state", state)
    logger.info(f"[INSTALLER] State -> {state}")


def _fail(state: str, reason: str):
    """Record failure and increment retry counter."""
    with _lock:
        settings.set(_NAMESPACE, "install_state", state)
        settings.set(_NAMESPACE, "failure_reason", reason)
        count = settings.get(_NAMESPACE, "retry_count", 0)
        settings.set(_NAMESPACE, "retry_count", count + 1)
        settings.set(_NAMESPACE, "last_attempt_ts", time.time())
    logger.error(f"[INSTALLER] Failed: state={state} reason={reason}")


def _backoff_elapsed() -> bool:
    """Return True if enough time has passed since last failure."""
    count = settings.get(_NAMESPACE, "retry_count", 0)
    if count >= 5:
        return False  # Max auto-retries exceeded, require manual
    last = settings.get(_NAMESPACE, "last_attempt_ts", 0.0)
    wait = min(60 * (2 ** count), 3600)
    return (time.time() - last) >= wait


def _delete_cached_pkg():
    """Remove cached package file."""
    try:
        if os.path.isfile(_CACHED_PKG):
            os.unlink(_CACHED_PKG)
    except OSError:
        pass
    settings.set(_NAMESPACE, "pkg_cached_path", "")
    settings.set(_NAMESPACE, "pkg_cached_version", "")


def _do_download():
    """Execute the download and verify signature."""
    from plugins.wazuh.agent.wazuh_functions_darwin import download_package

    pkg_path = download_package(output_path=_CACHED_PKG)
    if not pkg_path:
        _fail(STATE_DOWNLOAD_FAILED, "dns_failed")
        return

    if not verify_package(pkg_path):
        _delete_cached_pkg()
        _fail(STATE_DOWNLOAD_FAILED, "signature_invalid")
        return

    with _lock:
        settings.set(_NAMESPACE, "pkg_cached_path", pkg_path)
        settings.set(_NAMESPACE, "pkg_cached_version", WAZUH_VERSION)
        settings.set(_NAMESPACE, "retry_count", 0)
        _set_state(STATE_DOWNLOADED)


def _confirm(ok: bool) -> None:
    """Send the wazuh-api confirm for the current attempt, once, off-thread."""
    request_id = settings.get(_NAMESPACE, "enroll_request_id", "")
    if request_id:
        settings.delete(_NAMESPACE, "enroll_request_id")
        api_enrollment.finish_async(request_id, ok)
    else:
        enrollment_tokens.remove_local_token_file()


def _confirm_and_fail(reason: str) -> None:
    api_enrollment.set_last_failure(reason)
    _confirm(ok=False)
    _fail(STATE_INSTALL_FAILED, reason)


def _install_succeeded(details: dict):
    """Handle successful install completion."""
    agent_name = settings.get(_NAMESPACE, "enroll_agent_name", "")
    if agent_name:
        settings.set(_NAMESPACE, "agent_name", agent_name)
    _confirm(ok=True)
    enrollment = details.get("enrollment", "")
    if enrollment in ("enrolled", "restored"):
        _set_state(STATE_READY)
    else:
        _set_state(STATE_INSTALLED)

    settings.set(_NAMESPACE, "retry_count", 0)
    settings.set(_NAMESPACE, "enrolled_email", settings.get("auth", "email", ""))
    _delete_cached_pkg()  # Clean up cache after successful install
    logger.info(f"[INSTALLER] Install succeeded, enrollment={enrollment}")
