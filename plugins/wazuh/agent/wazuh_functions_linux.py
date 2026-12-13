"""
Wazuh Agent Functions for Linux
Handles download, install, start/stop of the Wazuh SIEM agent using systemd and package managers.
Author: Resistine Team
Copyright (c) Resistine 2025
Licensed under the GNU General Public License v2 or later
"""

import os
import platform
import socket
import subprocess
import tempfile
import re
import urllib.error
import urllib.request

from utils import settings
from utils.logger import logger
from gui.dialogs import CTkPasswordDialog

from plugins.wazuh.config import (
    LINUX_WAZUH_DEB_URL,
    LINUX_WAZUH_RPM_URL,
    LINUX_PKG_ARCH_MAP_DEB,
    LINUX_PKG_ARCH_MAP_RPM,
    LINUX_WAZUH_DIR,
)
from plugins.wazuh.agent import api_enrollment, enrollment
from plugins.wazuh.agent.api_enrollment import EnrollmentError
from utils.i18n import get_text

_AGENT_AUTH = f"{LINUX_WAZUH_DIR}/bin/wazuh-agent-auth"
_OSSEC_CONF = f"{LINUX_WAZUH_DIR}/etc/ossec.conf"


# Deployment variables passed to the package installer. Wazuh 5.0 packages
# write these into <agent><enrollment> in ossec.conf. The enrollment token is
# deliberately NOT passed here: without it the package installs but does not
# enroll, and we enroll explicitly with wazuh-agent-auth so we can react to
# the result (see plugins/wazuh/agent/enrollment.py).
def _deploy_env(agent_name, groups):
    return (
        f"WAZUH_AGENT_NAME='{agent_name}' "
        f"WAZUH_AGENT_GROUP='{groups}'"
    )

def run_privileged_command(command, timeout=120):
    """
    Run a command with elevated privileges using pkexec or sudo.
    Shows the password dialog if sudo is used.
    Returns (success, output).
    """
    logger.info(f"Attempting to run with pkexec: {command}")
    try:
        result = subprocess.run(
            ["pkexec"] + command, capture_output=True, text=True, timeout=timeout
        )
        if result.returncode == 0:
            return True, result.stdout.strip()
        else:
            logger.warning(
                f"pkexec failed (code {result.returncode}): {result.stderr.strip()}. Falling back to sudo."
            )
    except FileNotFoundError:
        logger.warning(get_text("wazuh.agent.wazuh_functions_linux.pkexec_not_found_falling_back"))
    except Exception as e:
        logger.warning(get_text("wazuh.agent.wazuh_functions_linux.error_running_pkexec_e", e=e))

    logger.info("Falling back to sudo with themed password prompt")
    dialog = CTkPasswordDialog(
        title=get_text("antivirus.clamav_platform_linux.authentication_required"),
        text=get_text("wazuh.agent.wazuh_functions_linux.enter_password_to_modify_wazuh"),
    )
    password = dialog.get_input()

    if not password:
        logger.error(get_text("vpn.wireguard.vpn_functions_linux.user_cancelled_password_prompt"))
        return False, "User cancelled"

    try:
        # Pass password to sudo via standard input
        sudo_command = ["sudo", "-S", "-p", ""] + command
        result = subprocess.run(
            sudo_command,
            input=password + "\n",
            capture_output=True,
            text=True,
            timeout=timeout
        )
        if result.returncode == 0:
            return True, result.stdout.strip()
        else:
            logger.error(f"sudo failed: {result.stderr.strip() + result.stdout.strip()}")
            return False, result.stderr.strip() + result.stdout.strip()
    except Exception as e:
        logger.error(f"Error executing command with sudo: {e}")
        return False, str(e)


def _get_machine_id():
    """Return the Linux machine ID."""
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"]:
        try:
            with open(path, "r") as f:
                return f.read().strip()
        except Exception:
            pass
    return None

def get_agent_name():
    """Return the agent's name.

    Once enrolled, the name wazuh-api assigned (stored at enrollment);
    before that, a stable local name: hostname + machine-id suffix.
    """
    enrolled = settings.get("wazuh", "agent_name", "")
    if enrolled:
        return enrolled
    hostname = socket.gethostname()
    machine_id = _get_machine_id()
    if machine_id:
        suffix = machine_id.replace("-", "")[-12:].upper()
        name = f"{hostname}-{suffix}"
    else:
        name = hostname
    return re.sub(r"[^A-Za-z0-9.\-_]", "", name)

def get_agent_group():
    """Return the user's email with '@' replaced by '.' to match the
    canonical group name created by /verify-otp.

    Stripped to the Wazuh-safe charset because the value is interpolated
    into a privileged shell script.
    """
    email = settings.get("auth", "email", "default")
    if email and email != "default":
        return re.sub(r"[^A-Za-z0-9.\-_]", "", email.replace("@", ".")) or "default"
    return "default"

def needs_reenrollment():
    enrolled = settings.get("wazuh", "enrolled_email", "")
    current = settings.get("auth", "email", "")
    if enrolled and current and enrolled != current:
        return True
    return False

def _make_agent_state_readable():
    """Best-effort shell to let the (non-root) app read the agent's live state.

    wazuh-agentd.state + ossec.log are root-owned and /var/ossec/var/run isn't
    even traversable by the app user, so the UI's connection status reads as
    'unknown'. Make the dirs traversable and the files world-readable so
    get_agent_connection() can report connected/pending/disconnected. Guarded so
    a permissions quirk never fails the enroll. (wazuh-agentd truncate-writes
    the state file, so the mode persists across updates.)
    """
    run = f"{LINUX_WAZUH_DIR}/var/run"
    return (
        f"chmod o+rx '{LINUX_WAZUH_DIR}/var' '{run}' '{LINUX_WAZUH_DIR}/logs' 2>/dev/null || true; "
        f"chmod o+r '{run}/wazuh-agentd.state' 2>/dev/null || true; "
        f"chmod o+r '{LINUX_WAZUH_DIR}/logs/ossec.log' 2>/dev/null || true"
    )


def _get_os_info():
    """Determine package family (deb, rpm, arch) using LinuxDistro utility.

    openSUSE/SLES is rpm-based — it uses the same .rpm artifact and the same
    ``rpm -ihv`` install path as Fedora — so it maps to "rpm".  remove_agent
    picks the correct uninstall tool (zypper vs dnf/yum) from the detected
    package manager independently, so it doesn't need its own family here.
    """
    from utils.distro import LinuxDistro
    if LinuxDistro.is_debian_like():
        return "deb"
    if LinuxDistro.is_fedora_like() or LinuxDistro.is_suse_like():
        return "rpm"
    if LinuxDistro.is_arch_like():
        return "arch"
    return None

def get_package_url():
    arch = platform.machine()
    os_type = _get_os_info()
    if os_type == "deb":
        arch_suffix = LINUX_PKG_ARCH_MAP_DEB.get(arch, "amd64")
        return LINUX_WAZUH_DEB_URL.format(arch=arch_suffix)
    elif os_type == "rpm" or os_type == "arch":
        # Arch uses the RPM artifact and extracts it with bsdtar (libarchive); upstream Wazuh ships no pacman package
        arch_suffix = LINUX_PKG_ARCH_MAP_RPM.get(arch, "x86_64")
        return LINUX_WAZUH_RPM_URL.format(arch=arch_suffix)
    return None

def is_agent_installed():
    return os.path.exists(LINUX_WAZUH_DIR)

def get_agent_status():
    if not is_agent_installed():
        return get_text("antivirus.not_installed")
    
    try:
        result = subprocess.run(
            ["systemctl", "is-active", "wazuh-agent"],
            capture_output=True,
            text=True,
            timeout=5
        )
        if result.stdout.strip() == "active":
            return "Running"
    except Exception as e:
        logger.warning(get_text("wazuh.agent.wazuh_functions_linux.could_not_check_wazuh_agent", e=e))
        
    # Check processes
    try:
        result = subprocess.run(
            ["pgrep", "-x", "wazuh-agentd"],
            capture_output=True,
            timeout=5,
        )
        if result.returncode == 0:
            return "Running"
    except Exception:
        pass
        
    return "Stopped"

def get_agent_connection():
    """Return the agent's live manager-connection status.

    One of ``connected`` / ``pending`` / ``disconnected`` / ``unknown``.
    Reads Wazuh's own wazuh-agentd.state; falls back to ossec.log. Distinct
    from get_agent_status(), which only reports whether the daemon is alive.
    """
    from plugins.wazuh.agent import agent_state

    return agent_state.read_agent_connection(
        os.path.join(LINUX_WAZUH_DIR, "var", "run", "wazuh-agentd.state"),
        os.path.join(LINUX_WAZUH_DIR, "logs", "ossec.log"),
    )

def download_package(progress_callback=None):
    url = get_package_url()
    if not url:
        logger.error("Unsupported OS type or architecture for Wazuh install")
        return None
        
    tmp_dir = tempfile.mkdtemp(prefix="wazuh_")
    filename = url.split("/")[-1]
    pkg_path = os.path.join(tmp_dir, filename)

    if progress_callback:
        progress_callback("Downloading Wazuh agent...")

    logger.info(f"Downloading Wazuh package from {url}")
    try:
        urllib.request.urlretrieve(url, pkg_path)
        logger.info(f"Downloaded to {pkg_path}")
        return pkg_path
    except urllib.error.HTTPError as e:
        logger.error(f"Download failed: HTTP {e.code} {e.reason}")
        return None
    except urllib.error.URLError as e:
        logger.error(f"Download failed: {e.reason}")
        return None
    except Exception as e:
        logger.error(f"Download error: {e}")
        return None

def write_env_file(agent_name, agent_group):
    # Not using env file for Linux, we'll pass via environment to the installer or patch ossec.conf
    pass

_KEY_BACKUP = os.path.expanduser("~/.config/resistine/wazuh_client.keys")
_CLIENT_KEYS = f"{LINUX_WAZUH_DIR}/etc/client.keys"

def start_agent():
    if get_agent_status() == "Running":
        return True
        
    # Restore key if missing
    if os.path.exists(_KEY_BACKUP):
        script = f"""
        if [ ! -s '{_CLIENT_KEYS}' ]; then
            if [ -s '{_KEY_BACKUP}' ]; then
                cp '{_KEY_BACKUP}' '{_CLIENT_KEYS}'
                chmod 640 '{_CLIENT_KEYS}'
                chown wazuh:wazuh '{_CLIENT_KEYS}' || chown root:wazuh '{_CLIENT_KEYS}'
            fi
        fi
        systemctl enable wazuh-agent
        systemctl start wazuh-agent
        """
        success, output = run_privileged_command(["sh", "-c", script])
        return success
    else:
        success, output = run_privileged_command(["systemctl", "start", "wazuh-agent"])
        return success

def restore_client_key_if_needed():
    if needs_reenrollment():
        return False
        
    if not os.path.exists(_KEY_BACKUP):
        return True
        
    script = f"""
        if [ ! -s '{_CLIENT_KEYS}' ]; then
            if [ -s '{_KEY_BACKUP}' ]; then
                cp '{_KEY_BACKUP}' '{_CLIENT_KEYS}'
                chmod 640 '{_CLIENT_KEYS}'
                chown wazuh:wazuh '{_CLIENT_KEYS}' || chown root:wazuh '{_CLIENT_KEYS}'
                systemctl restart wazuh-agent
                echo KEY_RESTORED
            fi
        fi
        """
    success, output = run_privileged_command(["sh", "-c", script])
    return success

def stop_agent():
    if not is_agent_installed():
        return True
        
    success, output = run_privileged_command(["systemctl", "stop", "wazuh-agent"])
    
    # Verify stopped
    try:
        if subprocess.run(["pgrep", "-x", "wazuh-agentd"], capture_output=True).returncode == 0:
            run_privileged_command(["pkill", "-9", "-f", f"{LINUX_WAZUH_DIR}/bin/wazuh-"])
    except:
        pass
        
    return get_agent_status() != "Running"

def agent_present(wipe_keys: bool = False) -> bool:
    """Return True if there's a Wazuh agent (or key backup) worth removing.

    Mirrors remove_agent's guard so callers batching privileged work (e.g. the
    app uninstaller) can decide whether to include the teardown commands.
    """
    return is_agent_installed() or (wipe_keys and os.path.exists(_KEY_BACKUP))


def build_remove_script(wipe_keys: bool = False) -> str:
    """Build the privileged shell script that tears down the Wazuh agent.

    Split out from remove_agent so the app-level uninstaller can fold these
    commands into a single privilege-escalation prompt instead of running its
    own. See remove_agent for the per-distro rationale.
    """
    from utils.distro import LinuxDistro

    os_type = _get_os_info()
    pkg_mgr = LinuxDistro.get_package_manager()
    backup_dir = os.path.dirname(_KEY_BACKUP)

    # --- Stop + disable the service (init-system aware) ---
    # wazuh-control stops the agent regardless of init system; the unit/init
    # script teardown then differs between systemd and OpenRC/SysV.
    stop_cmd = f"'{LINUX_WAZUH_DIR}/bin/wazuh-control' stop 2>/dev/null || true"
    if LinuxDistro.is_systemd():
        service_teardown = (
            "systemctl stop wazuh-agent || true; "
            "systemctl disable wazuh-agent || true; "
            "rm -f /usr/lib/systemd/system/wazuh-agent.service "
            "/etc/systemd/system/wazuh-agent.service; "
            "systemctl daemon-reload || true"
        )
    else:
        # OpenRC (rc-service/rc-update) or SysV (service) fallback.
        service_teardown = (
            "(rc-service wazuh-agent stop 2>/dev/null || "
            "service wazuh-agent stop 2>/dev/null) || true; "
            "(rc-update del wazuh-agent 2>/dev/null || true); "
            "rm -f /etc/init.d/wazuh-agent"
        )

    # --- Package removal + orphan user/group cleanup ---
    # Recognized package managers run postrm/postun hooks that drop the wazuh
    # user/group, so we let them handle it. Arch and the no-package-manager
    # fallback are extraction-based, so they must remove the user/group by hand.
    manual_user_cleanup = (
        "userdel wazuh 2>/dev/null || true; groupdel wazuh 2>/dev/null || true"
    )
    if os_type == "arch":
        pkg_remove = ""
        cleanup_users = manual_user_cleanup
    elif pkg_mgr == "apt":
        pkg_remove = "apt-get remove -y wazuh-agent || true"
        cleanup_users = ""
    elif pkg_mgr in ("dnf", "yum"):
        pkg_remove = f"{pkg_mgr} remove -y wazuh-agent || true"
        cleanup_users = ""
    elif pkg_mgr == "zypper":
        pkg_remove = "zypper --non-interactive remove wazuh-agent || true"
        cleanup_users = ""
    else:
        # No recognized package manager: the install can only have been placed
        # by extraction, so tear it down by path like the Arch case.
        pkg_remove = ""
        cleanup_users = manual_user_cleanup

    # --- Preserve or wipe the enrollment key backup ---
    # Runs before pkg_remove/rm -rf so client.keys still exists to be copied.
    if wipe_keys:
        key_phase = f"rm -f '{_KEY_BACKUP}'"
    else:
        key_phase = (
            f"mkdir -p '{backup_dir}'; "
            f"cp '{_CLIENT_KEYS}' '{_KEY_BACKUP}' 2>/dev/null || true; "
            f"chown {os.getuid()}:{os.getgid()} '{_KEY_BACKUP}' 2>/dev/null || true"
        )

    return f"""
        {stop_cmd}
        {service_teardown}
        {key_phase}
        {pkg_remove}
        {cleanup_users}
        rm -rf '{LINUX_WAZUH_DIR}'
    """


def remove_agent(wipe_keys: bool = False):
    """Uninstall the Wazuh agent and clean up system resources.

    Removal is driven by the detected package manager and init system rather
    than a single hard-coded path, so it works across apt/dnf/yum/zypper and
    both systemd and non-systemd (OpenRC/SysV) hosts:

    * Package-managed installs (deb/rpm/zypper) are removed by the package
      manager, whose postrm/postun hooks drop the wazuh user and group.
    * Arch installs are bsdtar-extracted and tracked by no package manager, so
      they are always torn down by path with a manual user/group cleanup.
    * Hosts with no recognized package manager fall back to the same manual
      teardown as Arch (the install can only have been extraction-based).

    When ``wipe_keys=True`` (used on user logout) the persistent client.keys
    backup is also deleted so the next user starts with a clean enrollment.
    """
    if not agent_present(wipe_keys):
        return True

    script = build_remove_script(wipe_keys)
    success, output = run_privileged_command(["sh", "-c", script])
    if success:
        logger.info("Wazuh agent removed successfully")
    else:
        logger.error(f"Failed to remove Wazuh agent: {output}")
    return success

def _enroll_script(token_file, agent_name, groups, force=False):
    return enrollment.build_posix_enroll_script(
        agent_auth=_AGENT_AUTH,
        ossec_conf=_OSSEC_CONF,
        client_keys=_CLIENT_KEYS,
        token_file=token_file,
        agent_name=agent_name,
        groups=groups,
        edit_cmd="sed -i",
        force=force,
    )


def _key_backup_script():
    backup_dir = os.path.dirname(_KEY_BACKUP)
    return (
        f"mkdir -p '{backup_dir}' && cp '{_CLIENT_KEYS}' '{_KEY_BACKUP}' 2>/dev/null; "
        f"chown {os.getuid()}:{os.getgid()} '{_KEY_BACKUP}' 2>/dev/null; true"
    )


def _install_cmd(os_type, pkg_path, agent_name, groups):
    deploy_env = _deploy_env(agent_name, groups)
    if os_type == "deb":
        return f"{deploy_env} dpkg -i '{pkg_path}'"
    if os_type == "rpm":
        return f"{deploy_env} rpm -ihv '{pkg_path}'"
    if os_type == "arch":
        # No postinst runs when extracting with bsdtar — create the wazuh
        # user/group, extract and fix ownership. Name + groups are pinned in
        # ossec.conf by the enrollment script; the manager address comes from
        # the token via wazuh-agent-auth.
        return (
            "(getent group wazuh >/dev/null || groupadd --system wazuh) && "
            "(getent passwd wazuh >/dev/null || useradd --system --no-create-home "
            "--home /var/ossec --shell /sbin/nologin -g wazuh wazuh) && "
            f"bsdtar -xpf '{pkg_path}' -C / && "
            "chown -R wazuh:wazuh /var/ossec"
        )
    return None


def full_install(progress_callback=None):
    """Download, install and enroll the Wazuh 5.0 agent in one privileged run.

    The token, agent name and groups come from wazuh-api (api_enrollment).
    """
    def _p(msg):
        if progress_callback:
            progress_callback(msg)

    pkg_path = download_package(progress_callback)
    if not pkg_path:
        _p("Download failed")
        return False

    os_type = _get_os_info()
    if os_type not in ("deb", "rpm", "arch"):
        logger.error("Unsupported Linux distribution for Wazuh install")
        _p(get_text("wazuh.installation_failed"))
        return False

    # One wazuh-api request per install attempt, after the download.
    _p("Requesting enrollment from the Resistine server...")
    try:
        grant = api_enrollment.begin()
    except EnrollmentError as e:
        logger.error(f"[WAZUH] Install aborted: enrollment request failed ({e.reason})")
        _p(f"Installation failed: {e.reason}")
        return False

    ok, reason = False, ""
    token_file = enrollment.write_token_file()
    try:
        if not token_file:
            reason = "token_file_failed"
            _p(f"Installation failed: {reason}")
            return False

        install_cmd = _install_cmd(os_type, pkg_path, grant.agent_name, grant.groups_csv)
        # Stop on install failure; only start the agent once it holds a key.
        # Failures exit 0 on purpose: the outcome is reported via the
        # ENROLL_RESULT line, and a non-zero exit would make
        # run_privileged_command fall back from pkexec to sudo and re-run it.
        script = f"""
            {install_cmd} || {{ echo ENROLL_RESULT=failed REASON=install_pkg; rm -f '{token_file}'; exit 0; }}
            systemctl stop wazuh-agent 2>/dev/null
            {_enroll_script(token_file, grant.agent_name, grant.groups_csv)}
            if [ "$RS_ENROLLED" -ne 1 ]; then exit 0; fi
            {_key_backup_script()}
            systemctl daemon-reload
            systemctl enable wazuh-agent
            systemctl restart wazuh-agent
            sleep 2
            {_make_agent_state_readable()}
        """

        _p("Installing Wazuh agent (admin password required)...")
        success, output = run_privileged_command(["sh", "-c", script], timeout=300)
        result = enrollment.parse_enroll_result(output)
        logger.info(f"[WAZUH] install ok={success} enrollment={result}")

        if success and result["result"] == enrollment.RESULT_ENROLLED:
            settings.set("wazuh", "enrolled_email", settings.get("auth", "email", ""))
            settings.set("wazuh", "agent_name", grant.agent_name)
            ok = True
            _p("Confirming with the Resistine server...")
            return True

        reason = result["reason"] or "install_failed"
        logger.error(f"[WAZUH] Install/enrollment failed: {reason} output={output!r}")
        _p(f"Installation failed: {reason}")
        return False
    finally:
        enrollment.remove_token_file(token_file)
        # Always report the result; on "ok" this waits (up to ~60 s) until
        # the manager sees the agent and has fixed its groups if needed.
        api_enrollment.finish(grant, ok, reason)
        if ok:
            _p("Wazuh agent installed and running")


def reenroll_agent():
    """Enroll the installed agent again with a fresh wazuh-api grant.

    Used when the agent is Running but never reaches ``connected`` (e.g. the
    old agent was deleted server-side after a reinstall, invalidating the
    reused key). Requests a new grant, wipes the local key + backup, enrolls
    under the returned agent_name with --force-enroll, restarts and confirms.
    Returns (ok, msg).
    """
    if not is_agent_installed():
        return (False, "Wazuh agent is not installed")

    try:
        grant = api_enrollment.begin()
    except EnrollmentError as e:
        return (False, e.reason)

    ok, reason = False, ""
    token_file = enrollment.write_token_file()
    try:
        if not token_file:
            reason = "token_file_failed"
            return (False, reason)
        script = f"""
            systemctl stop wazuh-agent 2>/dev/null
            pkill -9 -f '{LINUX_WAZUH_DIR}/bin/wazuh-' 2>/dev/null
            rm -f '{_KEY_BACKUP}'
            {_enroll_script(token_file, grant.agent_name, grant.groups_csv, force=True)}
            if [ "$RS_ENROLLED" -ne 1 ]; then exit 0; fi  # see full_install
            {_key_backup_script()}
            systemctl enable wazuh-agent 2>/dev/null
            systemctl restart wazuh-agent
            sleep 2
            {_make_agent_state_readable()}
        """
        success, output = run_privileged_command(["sh", "-c", script])
        result = enrollment.parse_enroll_result(output)
        if success and result["result"] == enrollment.RESULT_ENROLLED:
            settings.set("wazuh", "agent_name", grant.agent_name)
            logger.info(f"Wazuh re-enrolled as {grant.agent_name}")
            ok = True
            return (True, f"Re-enrolled as {grant.agent_name}")
        reason = result["reason"] or "enroll_failed"
        logger.error(f"Wazuh re-enroll failed: {output!r}")
        return (False, reason)
    finally:
        enrollment.remove_token_file(token_file)
        api_enrollment.finish(grant, ok, reason)
