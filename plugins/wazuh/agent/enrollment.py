"""
Wazuh 5.0 Agent Enrollment — shared helpers for macOS, Linux and Windows.

Wazuh 5.0 agents enroll with an *enrollment token* created on the manager
(``wazuh-manager-authd --create-enrollment-token --address <manager>``). The
token carries the manager address, the enrollment credential and the CA pin,
and the agent enrolls and talks to the manager over HTTPS on 1517/TCP.

Install flow used on every platform:

  1. Install the agent package WITHOUT the token, passing only
     WAZUH_AGENT_NAME and WAZUH_AGENT_GROUP. The package writes them into
     ``<agent><enrollment>`` in ossec.conf and does not start the agent.
  2. Write the token to a private temp file and run
     ``wazuh-agent-auth --token-file <file>`` explicitly, so we get an exit
     code and can react to it (duplicate name, missing group, ...).
  3. Delete the token file, back up client.keys, start the agent.

The token is never put on a command line, in an env file or in a log.

Groups: agents enroll into ``default`` plus the user's own group. Enrollment
is refused when a listed group does not exist on the manager, so on a refusal
we fall back to ``default`` alone — the agent is always enrolled and sending
data, and moving it into the user's group is left to the server side.

Token source (in priority order):
  1. Encrypted app setting  wazuh.enrollment_token  (save_enrollment_token)
  2. Environment variable   RESISTINE_WAZUH_ENROLLMENT_TOKEN
  3. File                   <config dir>/wazuh_enrollment_token
A backend-issued per-user token can later be plugged in at the top of
get_enrollment_token() without touching the platform installers.

Author: Resistine Team
Copyright (c) Resistine 2025
Licensed under the GNU General Public License v2 or later
"""

import os
import re
import tempfile
from typing import Optional

from utils import settings
from utils.logger import logger

from plugins.wazuh.config import WAZUH_DEFAULT_GROUP

TOKEN_ENV_VAR = "RESISTINE_WAZUH_ENROLLMENT_TOKEN"
TOKEN_FILE_NAME = "wazuh_enrollment_token"
_SETTINGS_NS = "wazuh"
_SETTINGS_KEY = "enrollment_token"

# Wazuh agent names and group names: alphanumerics, dot, dash, underscore.
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")

# Markers printed by the enrollment scripts so callers can parse the outcome.
RESULT_ENROLLED = "enrolled"
RESULT_FAILED = "failed"

# Max wazuh-agent-auth attempts: room for one group fallback, one duplicate-
# name rename and a transient-network retry.
MAX_ENROLL_ATTEMPTS = 4


# ---------------------------------------------------------------------------
# Token storage
# ---------------------------------------------------------------------------


def _token_file_path() -> str:
    return os.path.join(settings.get_config_dir(), TOKEN_FILE_NAME)


def get_enrollment_token() -> Optional[str]:
    """Return the enrollment token for this deployment, or None if unset."""
    token = settings.get_secret(_SETTINGS_NS, _SETTINGS_KEY)
    if not token:
        token = os.environ.get(TOKEN_ENV_VAR, "")
    if not token:
        try:
            with open(_token_file_path(), encoding="utf-8") as f:
                token = f.read()
        except OSError:
            token = ""
    token = (token or "").strip()
    return token or None


def has_enrollment_token() -> bool:
    return get_enrollment_token() is not None


def save_enrollment_token(token: str) -> bool:
    """Store the token encrypted in the app settings."""
    token = (token or "").strip()
    if not token:
        return False
    return settings.set_secret(_SETTINGS_NS, _SETTINGS_KEY, token)


def write_token_file(token: Optional[str] = None) -> Optional[str]:
    """Write the token to a private (0600) temp file and return its path.

    The privileged enrollment step reads and deletes it; callers should also
    call remove_token_file() afterwards in case that step never ran.
    """
    token = token or get_enrollment_token()
    if not token:
        logger.error("[WAZUH] No enrollment token configured")
        return None
    fd, path = tempfile.mkstemp(prefix="resistine-wazuh-", suffix=".token")
    try:
        os.chmod(path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(token + "\n")
        return path
    except OSError as e:
        logger.error(f"[WAZUH] Could not write enrollment token file: {e}")
        remove_token_file(path)
        return None


def remove_token_file(path: Optional[str]) -> None:
    if not path:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Groups
# ---------------------------------------------------------------------------


def is_safe_name(value: str) -> bool:
    return bool(value) and bool(_SAFE_NAME_RE.match(value))


def build_enrollment_groups(user_group: Optional[str]) -> str:
    """Return the comma-separated group list for enrollment.

    Always starts with the default group; the user's group is appended when
    it is a valid, non-default group name.
    """
    groups = [WAZUH_DEFAULT_GROUP]
    if user_group and user_group != WAZUH_DEFAULT_GROUP and is_safe_name(user_group):
        groups.append(user_group)
    return ",".join(groups)


# ---------------------------------------------------------------------------
# POSIX enrollment script (Linux + macOS re-enroll)
# ---------------------------------------------------------------------------


def build_posix_enroll_script(
    *,
    agent_auth: str,
    ossec_conf: str,
    client_keys: str,
    token_file: str,
    agent_name: str,
    groups: str,
    edit_cmd: str = "sed -i",
    force: bool = False,
) -> str:
    """Return a POSIX sh snippet that enrolls the agent with a token.

    The snippet pins <agent_name>/<groups> in ossec.conf, runs
    wazuh-agent-auth with retries and fallbacks, deletes the token file, and
    prints exactly one result line:

        ENROLL_RESULT=enrolled NAME=<name> GROUPS=<groups>
        ENROLL_RESULT=failed REASON=<reason> NAME=<name> GROUPS=<groups>

    It sets $RS_ENROLLED to 1 on success so the surrounding script can stop
    before starting an agent that has no key.

    ``edit_cmd`` is the in-place line editor: "sed -i" (GNU, Linux) or
    "perl -pi -e" (macOS, whose BSD sed can't insert newlines). Both take
    the same ``'s|a|b|' file`` shape. Names and groups are validated to
    [A-Za-z0-9._-] (plus commas for groups) so they are safe in the pattern.
    """
    if not is_safe_name(agent_name):
        raise ValueError(f"unsafe agent name: {agent_name!r}")
    if not all(is_safe_name(g) for g in groups.split(",")):
        raise ValueError(f"unsafe group list: {groups!r}")

    force_flag = " --force-enroll" if force else ""
    e = edit_cmd
    return f"""
RS_BASE_NAME='{agent_name}'
RS_NAME='{agent_name}'
RS_GROUPS='{groups}'
RS_CONF='{ossec_conf}'
RS_TOKEN='{token_file}'
RS_ENROLLED=0
RS_REASON=enroll_failed

rs_set_conf() {{
    if grep -q '<agent_name>' "$RS_CONF"; then
        {e} "s|<agent_name>[^<]*</agent_name>|<agent_name>$RS_NAME</agent_name>|" "$RS_CONF"
    elif grep -q '<enrollment>' "$RS_CONF"; then
        {e} "s|<enrollment>|<enrollment>\\n      <agent_name>$RS_NAME</agent_name>|" "$RS_CONF"
    else
        {e} "s|</agent>|  <enrollment>\\n      <agent_name>$RS_NAME</agent_name>\\n    </enrollment>\\n  </agent>|" "$RS_CONF"
    fi
    if grep -q '<groups>' "$RS_CONF"; then
        {e} "s|<groups>[^<]*</groups>|<groups>$RS_GROUPS</groups>|" "$RS_CONF"
    else
        {e} "s|<enrollment>|<enrollment>\\n      <groups>$RS_GROUPS</groups>|" "$RS_CONF"
    fi
}}

rm -f '{client_keys}'
rs_set_conf
rs_i=0
while [ "$rs_i" -lt {MAX_ENROLL_ATTEMPTS} ]; do
    rs_i=$((rs_i + 1))
    rs_out=$('{agent_auth}'{force_flag} --token-file "$RS_TOKEN" 2>&1)
    rs_rc=$?
    echo "$rs_out"
    if [ "$rs_rc" -eq 0 ]; then
        RS_ENROLLED=1
        break
    fi
    case "$rs_out" in
        *9008*|*[Dd]uplicate*name*)
            RS_REASON=duplicate_name
            RS_NAME="$RS_BASE_NAME-$(date +%s | tail -c 7)-$rs_i"
            rs_set_conf
            continue
            ;;
    esac
    case "$rs_rc" in
        2) RS_REASON=token_rejected; break ;;
        4)
            if [ "$RS_GROUPS" != '{WAZUH_DEFAULT_GROUP}' ]; then
                echo "enrollment refused with groups $RS_GROUPS; retrying with {WAZUH_DEFAULT_GROUP} only"
                RS_GROUPS='{WAZUH_DEFAULT_GROUP}'
                rs_set_conf
                continue
            fi
            RS_REASON=enrollment_refused
            break
            ;;
        3) RS_REASON=ca_not_established ;;
        *) RS_REASON="enroll_rc_$rs_rc" ;;
    esac
    case "$rs_out" in
        *"onnection refused"*|*nreachable*|*"nable to connect"*|*"timed out"*|*"esolve"*)
            RS_REASON=manager_unreachable ;;
    esac
    sleep 3
done
rm -f "$RS_TOKEN"
if [ "$RS_ENROLLED" -eq 1 ]; then
    echo "ENROLL_RESULT={RESULT_ENROLLED} NAME=$RS_NAME GROUPS=$RS_GROUPS"
else
    echo "ENROLL_RESULT={RESULT_FAILED} REASON=$RS_REASON NAME=$RS_NAME GROUPS=$RS_GROUPS"
fi
"""


def parse_enroll_result(output: str) -> dict:
    """Parse the ENROLL_RESULT line from an enrollment script's output.

    Returns {"result", "reason", "name", "groups"}; result is "" when no
    result line was found (e.g. the privileged call never ran).
    """
    parsed = {"result": "", "reason": "", "name": "", "groups": ""}
    for line in (output or "").splitlines():
        line = line.strip()
        if not line.startswith("ENROLL_RESULT="):
            continue
        for part in line.split():
            key, _, value = part.partition("=")
            key = key.lower()
            if key == "enroll_result":
                parsed["result"] = value
            elif key in parsed:
                parsed[key] = value
    return parsed
