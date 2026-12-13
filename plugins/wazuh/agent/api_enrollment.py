"""
Agent enrollment through wazuh-api — implements installer-enrollment-contract.md.

wazuh-api hands out a single-use Wazuh enrollment token to an endpoint that is
already on the VPN, after creating the customer's group if it is missing.

Flow (one wazuh-api request per install attempt):

  1. ``begin()``  POST {base}/api/v1/me/agent-enrollment  {"device_name": ...}
     with ``Authorization: Bearer <access token from /verify-otp>``.
     Returns a Grant: request_id, token, agent_name, groups. The token is
     written to <config dir>/wazuh_enrollment_token for the platform installer.
  2. The platform installer enrolls the agent under exactly ``agent_name`` and
     ``groups`` with that token.
  3. ``finish(grant, ok)``  deletes the token file and always sends
     POST {base}/api/v1/me/agent-enrollment/confirm  {"request_id", "status"}.
     For "ok" a 404 ("Agent has not enrolled yet") is retried every 5 s up to
     12 times; "failed" makes the server revoke the token.

Rules from the contract: never log or display the access token or the
enrollment token (the request ID is fine), the enrollment token goes only to
the local token file and the agent installer, and there is no fallback to a
hard-coded or manually supplied token.

Author: Resistine Team
Copyright (c) Resistine 2025
Licensed under the GNU General Public License v2 or later
"""

import os
import re
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional

from utils import settings
from utils.logger import logger

from plugins.wazuh.config import WAZUH_API_BASE
from plugins.wazuh.agent import enrollment

# --- Access token (from /verify-otp) ---
# Stored encrypted in the "auth" namespace, which logout clears.
_AUTH_NS = "auth"
_ACCESS_TOKEN_KEY = "access_token"

# --- wazuh-api endpoint ---
API_BASE_ENV_VAR = "RESISTINE_WAZUH_API_BASE"
_SETTINGS_NS = "wazuh"
_API_BASE_KEY = "api_base"
REQUEST_PATH = "/api/v1/me/agent-enrollment"
CONFIRM_PATH = "/api/v1/me/agent-enrollment/confirm"

HTTP_TIMEOUT = 20            # seconds per HTTP call
RETRY_503_DELAY = 30         # contract: retry after 30 s ...
RETRY_503_MAX = 3            # ... up to 3 times
CONFIRM_404_DELAY = 5        # contract: wait 5 s ...
CONFIRM_404_MAX = 12         # ... up to about 12 times

# --- Failure reasons (shared with the wizard / Agent page messages) ---
REASON_NOT_SIGNED_IN = "not_signed_in"          # no access token stored
REASON_AUTH_EXPIRED = "auth_expired"            # 401
REASON_UNAVAILABLE = "enrollment_unavailable"   # 404 on the request
REASON_INVALID = "enrollment_invalid"           # 422
REASON_RATE_LIMITED = "rate_limited"            # 429
REASON_SERVER = "server_unavailable"            # 503 after retries / 5xx
REASON_UNREACHABLE = "wazuh_api_unreachable"    # network error
REASON_BAD_RESPONSE = "bad_response"            # 200 without usable fields

# Failures where retrying the agent enrollment can't help: the wizard must not
# re-enroll after these and should show the matching message instead.
NO_REENROLL_REASONS = frozenset({
    REASON_NOT_SIGNED_IN, REASON_AUTH_EXPIRED, REASON_UNAVAILABLE,
    REASON_INVALID, REASON_RATE_LIMITED, REASON_SERVER, REASON_UNREACHABLE,
    REASON_BAD_RESPONSE, "token_rejected", "duplicate_name",
})

_DEVICE_NAME_MAX = 100
_last_failure = {"reason": ""}


class EnrollmentError(Exception):
    """wazuh-api refused or could not hand out an enrollment token."""

    def __init__(self, reason: str, status: Optional[int] = None):
        super().__init__(reason)
        self.reason = reason
        self.status = status


@dataclass
class Grant:
    request_id: str
    agent_name: str
    groups: List[str]
    token_file: str = ""
    token: str = field(default="", repr=False)   # never shown in repr/logs

    @property
    def groups_csv(self) -> str:
        return ",".join(self.groups)


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


def save_access_token(token: str) -> bool:
    token = (token or "").strip()
    if not token:
        return False
    return settings.set_secret(_AUTH_NS, _ACCESS_TOKEN_KEY, token)


def get_access_token() -> Optional[str]:
    token = settings.get_secret(_AUTH_NS, _ACCESS_TOKEN_KEY)
    return (token or "").strip() or None


def get_api_base() -> str:
    """wazuh-api base URL: env override, then setting, then the default."""
    base = (os.environ.get(API_BASE_ENV_VAR)
            or settings.get(_SETTINGS_NS, _API_BASE_KEY, "")
            or WAZUH_API_BASE)
    return base.rstrip("/")


def device_name(hostname: Optional[str] = None) -> str:
    """Host name in the contract's format: [A-Za-z0-9._-], starting with a
    letter or digit, at most 100 characters; other characters become '-'."""
    name = re.sub(r"[^A-Za-z0-9._-]", "-", hostname or socket.gethostname() or "")
    name = re.sub(r"^[^A-Za-z0-9]+", "", name)[:_DEVICE_NAME_MAX]
    return name or "device"


def last_failure_reason() -> str:
    """Reason of the most recent failed enrollment attempt ("" if none)."""
    return _last_failure["reason"]


def set_last_failure(reason: str) -> None:
    _last_failure["reason"] = reason or ""


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------


def _verify():
    if get_api_base().startswith("https://"):
        from utils.tls import resistine_ca_verify
        return resistine_ca_verify()
    return True


def _post(path: str, access_token: str, body: dict):
    import requests
    return requests.post(
        get_api_base() + path,
        json=body,
        headers={"Authorization": f"Bearer {access_token}",
                 "Content-Type": "application/json"},
        timeout=HTTP_TIMEOUT,
        verify=_verify(),
    )


def _status_reason(status: int) -> str:
    return {
        401: REASON_AUTH_EXPIRED,
        403: REASON_UNAVAILABLE,
        404: REASON_UNAVAILABLE,
        422: REASON_INVALID,
        429: REASON_RATE_LIMITED,
    }.get(status, REASON_SERVER)


# ---------------------------------------------------------------------------
# Request
# ---------------------------------------------------------------------------


def request_enrollment(sleep: Optional[Callable[[float], None]] = None) -> Grant:
    """POST the enrollment request. Raises EnrollmentError on failure."""
    sleep = sleep or time.sleep
    access_token = get_access_token()
    if not access_token:
        raise EnrollmentError(REASON_NOT_SIGNED_IN)

    body = {"device_name": device_name()}
    attempt = 0
    while True:
        attempt += 1
        try:
            resp = _post(REQUEST_PATH, access_token, body)
        except Exception as e:  # requests.RequestException and TLS errors
            logger.error(f"[ENROLL] wazuh-api unreachable: {type(e).__name__}")
            raise EnrollmentError(REASON_UNREACHABLE) from None

        if resp.status_code == 503 and attempt <= RETRY_503_MAX:
            logger.warning(f"[ENROLL] wazuh-api 503, retry {attempt}/{RETRY_503_MAX} "
                           f"in {RETRY_503_DELAY}s")
            sleep(RETRY_503_DELAY)
            continue
        break

    if resp.status_code != 200:
        reason = _status_reason(resp.status_code)
        logger.error(f"[ENROLL] enrollment request refused: HTTP {resp.status_code} "
                     f"({reason})")
        raise EnrollmentError(reason, resp.status_code)

    try:
        data = resp.json()
        request_id = str(data["request_id"])
        token = data["token"]
        agent_name = data["agent_name"]
        groups = list(data.get("groups") or [])
    except Exception:
        logger.error("[ENROLL] enrollment answer is not in the expected format")
        raise EnrollmentError(REASON_BAD_RESPONSE, 200) from None

    if (not isinstance(token, str) or not token.strip()
            or not enrollment.is_safe_name(agent_name)
            or not groups or not all(enrollment.is_safe_name(g) for g in groups)):
        logger.error(f"[ENROLL] enrollment answer unusable (request_id={request_id})")
        # The server issued a token: revoke it.
        _send_confirm(access_token, request_id, ok=False)
        raise EnrollmentError(REASON_BAD_RESPONSE, 200)

    logger.info(f"[ENROLL] granted request_id={request_id} agent_name={agent_name} "
                f"groups={','.join(groups)}")
    return Grant(request_id=request_id, agent_name=agent_name,
                 groups=groups, token=token.strip())


def begin() -> Grant:
    """Request a grant and write its token to the local token file.

    Raises EnrollmentError (and records the reason) on failure.
    """
    set_last_failure("")
    try:
        grant = request_enrollment()
    except EnrollmentError as e:
        set_last_failure(e.reason)
        raise
    path = enrollment.write_local_token_file(grant.token)
    if not path:
        set_last_failure(REASON_BAD_RESPONSE)
        _send_confirm(get_access_token() or "", grant.request_id, ok=False)
        raise EnrollmentError(REASON_BAD_RESPONSE)
    grant.token_file = path
    return grant


# ---------------------------------------------------------------------------
# Confirm
# ---------------------------------------------------------------------------


def _send_confirm(access_token: str, request_id: str, ok: bool,
                  sleep: Optional[Callable[[float], None]] = None) -> Optional[dict]:
    """POST the confirm call. Never raises; returns the JSON answer or None."""
    sleep = sleep or time.sleep
    if not access_token or not request_id:
        return None
    body = {"request_id": request_id, "status": "ok" if ok else "failed"}
    tries = CONFIRM_404_MAX if ok else 1
    for i in range(1, tries + 1):
        try:
            resp = _post(CONFIRM_PATH, access_token, body)
        except Exception as e:
            logger.warning(f"[ENROLL] confirm {body['status']} not sent "
                           f"(request_id={request_id}): {type(e).__name__}")
            return None
        if resp.status_code == 200:
            try:
                data = resp.json()
            except Exception:
                data = {}
            logger.info(f"[ENROLL] confirm {body['status']} request_id={request_id} "
                        f"-> {data}")
            return data
        if ok and resp.status_code == 404 and i < tries:
            sleep(CONFIRM_404_DELAY)
            continue
        logger.warning(f"[ENROLL] confirm {body['status']} request_id={request_id} "
                       f"-> HTTP {resp.status_code}")
        return None
    return None


def finish(grant: Optional[Grant], ok: bool, reason: str = "") -> Optional[dict]:
    """Delete the token file and report the result (always, also on failure)."""
    enrollment.remove_local_token_file()
    if grant is None:
        return None
    grant.token = ""
    if not ok:
        set_last_failure(reason or last_failure_reason() or "enroll_failed")
    return _send_confirm(get_access_token() or "", grant.request_id, ok)


def finish_async(request_id: str, ok: bool) -> None:
    """finish() for callers on the UI thread (the ok-confirm can wait ~60 s)."""
    enrollment.remove_local_token_file()
    token = get_access_token() or ""
    threading.Thread(target=_send_confirm, args=(token, request_id, ok),
                     daemon=True).start()
