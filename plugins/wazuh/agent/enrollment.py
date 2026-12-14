"""
Wazuh 5.0 Agent Enrollment — shared helpers for macOS, Linux and Windows.

Wazuh 5.0 agents enroll with an *enrollment token* created on the manager
(``wazuh-manager-authd --create-enrollment-token --address <manager>``). The
token carries the manager address, the enrollment credential and the CA pin,
and the agent enrolls and talks to the manager over HTTPS on 1517/TCP.

The token, the agent name and the groups come from wazuh-api
(api_enrollment.py, installer-enrollment-contract.md): it is written to
<config dir>/wazuh_enrollment_token, and that file is the only token source.
There is no manual or hard-coded fallback.

Install flow used on every platform:

  1. Install the agent package WITHOUT the token, passing only
     WAZUH_AGENT_NAME and WAZUH_AGENT_GROUP (exactly the agent_name and
     groups wazuh-api returned). The package writes them into
     ``<agent><enrollment>`` in ossec.conf and does not start the agent.
  2. Copy the token to a private temp file and run
     ``wazuh-agent-auth --token-file <file>`` explicitly, so we get an exit
     code and can react to it.
  3. Delete the token files, back up client.keys, start the agent.

The token is never put on a command line, in an env file or in a log.

Groups: wazuh-api creates the customer's group before it issues the token.
If the manager still refuses the group list, we fall back to ``default``
alone so the agent is enrolled; the confirm call then lets the server put it
into the right groups.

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

TOKEN_FILE_NAME = "wazuh_enrollment_token"

# Wazuh agent names and group names: alphanumerics, dot, dash, underscore.
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")

# Markers printed by the enrollment scripts so callers can parse the outcome.
RESULT_ENROLLED = "enrolled"
RESULT_FAILED = "failed"

# Max wazuh-agent-auth attempts: room for one group fallback and transient
# network retries.
MAX_ENROLL_ATTEMPTS = 4


# ---------------------------------------------------------------------------
# Token storage
# ---------------------------------------------------------------------------


def _token_file_path() -> str:
    return os.path.join(settings.get_config_dir(), TOKEN_FILE_NAME)


def _write_private(path: str, token: str) -> None:
    """Write ``token`` to ``path`` readable by the current user only.

    POSIX: created with mode 0600. Windows: chmod only toggles read-only, so
    the protection is the per-user folder (%APPDATA% / %TEMP%) itself.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(token + "\n")


def get_enrollment_token() -> Optional[str]:
    """Return the token from <config dir>/wazuh_enrollment_token, or None."""
    try:
        with open(_token_file_path(), encoding="utf-8") as f:
            token = f.read().strip()
    except OSError:
        return None
    return token or None


def write_local_token_file(token: str) -> Optional[str]:
    """Write the wazuh-api token to <config dir>/wazuh_enrollment_token."""
    path = _token_file_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        _write_private(path, token)
        return path
    except OSError as e:
        logger.error(f"[WAZUH] Could not write the enrollment token file: {e}")
        remove_token_file(path)
        return None


def remove_local_token_file() -> None:
    remove_token_file(_token_file_path())


def write_token_file(token: Optional[str] = None) -> Optional[str]:
    """Copy the token to a private temp file for the privileged step.

    The privileged enrollment step reads and deletes it; callers should also
    call remove_token_file() afterwards in case that step never ran.
    """
    token = token or get_enrollment_token()
    if not token:
        logger.error("[WAZUH] No enrollment token available")
        return None
    # mkstemp creates the file with mode 0600 on POSIX; on Windows it sits in
    # the user's own %TEMP%.
    fd, path = tempfile.mkstemp(prefix="resistine-wazuh-", suffix=".token")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(token + "\n")
        return path
    except OSError as e:
        logger.error(f"[WAZUH] Could not write the enrollment token temp file: {e}")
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
# Names
# ---------------------------------------------------------------------------


def is_safe_name(value: str) -> bool:
    return bool(value) and bool(_SAFE_NAME_RE.match(value))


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
    wazuh-agent-auth with retries and the group fallback, deletes the token
    file, and prints exactly one result line:

        ENROLL_RESULT=enrolled NAME=<name> GROUPS=<groups>
        ENROLL_RESULT=failed REASON=<reason> NAME=<name> GROUPS=<groups>

    It sets $RS_ENROLLED to 1 on success so the surrounding script can stop
    before starting an agent that has no key.

    ``edit_cmd`` is the in-place line editor: "sed -i" (GNU, Linux) or
    "perl -pi -e" (macOS, whose BSD sed can't insert newlines). Edits of
    <agent_name>/<groups> are limited to the <enrollment> block. Names and groups are validated to
    [A-Za-z0-9._-] (plus commas for groups) so they are safe in the pattern.
    """
    if not is_safe_name(agent_name):
        raise ValueError(f"unsafe agent name: {agent_name!r}")
    if not all(is_safe_name(g) for g in groups.split(",")):
        raise ValueError(f"unsafe group list: {groups!r}")

    force_flag = " --force-enroll" if force else ""
    e_all = edit_cmd
    perl = "perl" in edit_cmd

    def scoped(sub: str) -> str:
        # Apply ``sub`` only to lines inside <enrollment>...</enrollment>.
        if perl:
            return f'{edit_cmd} "{sub} if /<enrollment>/../<\\/enrollment>/" "$RS_CONF"'
        return f'{edit_cmd} "/<enrollment>/,/<\\/enrollment>/ {sub}" "$RS_CONF"'

    return f"""
RS_NAME='{agent_name}'
RS_GROUPS='{groups}'
RS_CONF='{ossec_conf}'
RS_TOKEN='{token_file}'
RS_ENROLLED=0
RS_REASON=enroll_failed

# Only edit inside <enrollment>...</enrollment>: other modules have tags of
# the same name (syscollector's <groups>yes</groups>) that must stay.
rs_in_block() {{
    sed -n '/<enrollment>/,/<\\/enrollment>/p' "$RS_CONF" | grep -q "$1"
}}
rs_set_conf() {{
    if ! grep -q '<enrollment>' "$RS_CONF"; then
        {e_all} "s|</agent>|  <enrollment>\\n      <agent_name>$RS_NAME</agent_name>\\n      <groups>$RS_GROUPS</groups>\\n    </enrollment>\\n  </agent>|" "$RS_CONF"
        return
    fi
    if rs_in_block '<agent_name>'; then
        {scoped('s|<agent_name>[^<]*</agent_name>|<agent_name>$RS_NAME</agent_name>|')}
    else
        {e_all} "s|<enrollment>|<enrollment>\\n      <agent_name>$RS_NAME</agent_name>|" "$RS_CONF"
    fi
    if rs_in_block '<groups>'; then
        {scoped('s|<groups>[^<]*</groups>|<groups>$RS_GROUPS</groups>|')}
    else
        {e_all} "s|<enrollment>|<enrollment>\\n      <groups>$RS_GROUPS</groups>|" "$RS_CONF"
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
    # The name comes from wazuh-api and must be used as-is: no renaming.
    case "$rs_out" in
        *9008*|*[Dd]uplicate*name*) RS_REASON=duplicate_name; break ;;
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
