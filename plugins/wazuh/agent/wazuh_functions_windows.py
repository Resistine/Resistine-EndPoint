"""
Wazuh Agent Functions for Windows
Handles download, install, start/stop of the Wazuh SIEM agent and Sysmon
using PowerShell privilege escalation.
Author: Resistine Team
Copyright (c) Resistine 2025
Licensed under the GNU General Public License v2 or later
"""

import base64
import os
import re
import socket
import subprocess
import tempfile
import time
import winreg
import zipfile

from utils import settings
from utils.logger import logger
from utils.windows_admin import is_admin as _is_admin  # noqa: F401
from utils.windows_admin import run_privileged as _run_privileged

from plugins.wazuh.config import (
    WAZUH_DEFAULT_GROUP,
    WINDOWS_WAZUH_MSI_URL,
    WINDOWS_WAZUH_DIR,
    WINDOWS_SYSMON_ZIP_URL,
    WINDOWS_SYSMON_CONFIG_URL,
)
from plugins.wazuh.agent import api_enrollment, enrollment
from plugins.wazuh.agent.api_enrollment import EnrollmentError
from utils.i18n import get_text

_OSSEC_CONF = os.path.join(WINDOWS_WAZUH_DIR, "ossec.conf")
_CLIENT_KEYS = os.path.join(WINDOWS_WAZUH_DIR, "client.keys")
_KEY_BACKUP = os.path.join(os.environ.get("APPDATA", ""), "Resistine", "wazuh_client.keys")
_AGENT_AUTH = os.path.join(WINDOWS_WAZUH_DIR, "wazuh-agent-auth.exe")
_SERVICE_NAME = "WazuhSvc"

# Sysmon paths
_SYSMON_DIR = os.path.join(os.environ.get("PROGRAMFILES", r"C:\Program Files"), "Resistine", "Sysmon")
_SYSMON_EXE = os.path.join(_SYSMON_DIR, "Sysmon64.exe")
_SYSMON_CONFIG = os.path.join(_SYSMON_DIR, "sysmonconfig-export.xml")

# Sysmon localfile block to inject into ossec.conf
_SYSMON_LOCALFILE_BLOCK = """
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>"""

# Windows Defender localfile block to inject into ossec.conf
_DEFENDER_LOCALFILE_BLOCK = """
  <localfile>
    <location>Microsoft-Windows-Windows Defender/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>"""




def _get_machine_guid():
    """Return the Windows MachineGuid from the registry."""
    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
        )
        guid, _ = winreg.QueryValueEx(key, "MachineGuid")
        winreg.CloseKey(key)
        return guid
    except Exception as e:
        logger.warning(get_text("wazuh.agent.wazuh_functions_windows.could_not_read_machineguid_e", e=e))
        return None


def get_agent_name():
    """Return the agent's name.

    Once enrolled, the name wazuh-api assigned (stored at enrollment);
    before that, a stable local name: hostname + last 12 chars of MachineGuid.
    """
    enrolled = settings.get("wazuh", "agent_name", "")
    if enrolled:
        return enrolled
    hostname = socket.gethostname()
    guid = _get_machine_guid()
    if guid:
        suffix = guid.replace("-", "")[-12:].upper()
        name = f"{hostname}-{suffix}"
    else:
        name = hostname
    sanitized = re.sub(r"[^A-Za-z0-9.\-_]", "", name)
    if sanitized:
        return sanitized
    # Hostname was entirely non-ASCII or special chars. Fall back to a name
    # derived from the GUID so Wazuh enrollment still gets a unique value.
    if guid:
        return f"agent-{guid.replace('-', '')[-12:].upper()}"
    return "resistine-agent"


def get_agent_group():
    """Return the user's email (sanitized) as the agent group.

    Replaces '@' with '.' to match the canonical group name created by
    the /verify-otp backend.  Email flows into PowerShell commands
    (msiexec args) so it must also be stripped of shell metacharacters
    using the same allowlist as get_agent_name.
    """
    email = settings.get("auth", "email", "default")
    if email and email != "default":
        sanitized = re.sub(r"[^A-Za-z0-9.\-_]", "", email.replace("@", "."))
        if sanitized:
            return sanitized
    return "default"


def needs_reenrollment():
    """Return True if the agent was enrolled under a different email."""
    enrolled = settings.get("wazuh", "enrolled_email", "")
    current = settings.get("auth", "email", "")
    if enrolled and current and enrolled != current:
        logger.info(f"[WAZUH] Enrollment mismatch: enrolled={enrolled!r} current={current!r}")
        return True
    return False


def is_agent_installed():
    """Check whether the Wazuh agent is installed on Windows."""
    return os.path.isdir(WINDOWS_WAZUH_DIR) and os.path.exists(
        os.path.join(WINDOWS_WAZUH_DIR, "wazuh-agent.exe")
    )


def get_agent_status():
    """Return 'Running', 'Stopped', or 'Not Installed'."""
    if not is_agent_installed():
        return get_text("antivirus.not_installed")

    try:
        result = subprocess.run(
            ["sc", "query", _SERVICE_NAME],
            capture_output=True, text=True, timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if "RUNNING" in result.stdout:
            return "Running"
        if "START_PENDING" in result.stdout:
            # Service is mid-startup (common right after install). Treat it as
            # running so the UI doesn't flash a Stopped/Error state during the
            # transition; the next poll confirms the real state.
            return "Running"
        if "STOPPED" in result.stdout:
            return "Stopped"
    except Exception as e:
        logger.warning(get_text("wazuh.agent.wazuh_functions_windows.could_not_query_service_name", _SERVICE_NAME=_SERVICE_NAME, e=e))

    return "Stopped"


def get_agent_connection():
    """Return the agent's live manager-connection status.

    One of ``connected`` / ``pending`` / ``disconnected`` / ``unknown``.
    Reads Wazuh's own wazuh-agentd.state; falls back to ossec.log. Distinct
    from get_agent_status(), which only reports whether the service is alive.
    """
    from plugins.wazuh.agent import agent_state

    return agent_state.read_agent_connection(
        os.path.join(WINDOWS_WAZUH_DIR, "wazuh-agentd.state"),
        os.path.join(WINDOWS_WAZUH_DIR, "ossec.log"),
    )


def get_package_url():
    """Return the Wazuh MSI download URL."""
    return WINDOWS_WAZUH_MSI_URL


def _is_sysmon_installed():
    """Check if Sysmon service is installed."""
    try:
        result = subprocess.run(
            ["sc", "query", "Sysmon64"],
            capture_output=True, text=True, timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode == 0:
            return True
        # Try 32-bit service name
        result = subprocess.run(
            ["sc", "query", "Sysmon"],
            capture_output=True, text=True, timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        return result.returncode == 0
    except Exception:
        return False


def _download_file(url, dest_path, progress_callback=None, label="Downloading..."):
    """Download a file using PowerShell Invoke-WebRequest."""
    if progress_callback:
        progress_callback(label)

    logger.info(f"Downloading {url} -> {dest_path}")
    try:
        ps_cmd = (
            f"[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; "
            f"Invoke-WebRequest -Uri '{url}' -OutFile '{dest_path}' -UseBasicParsing"
        )
        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=300,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode == 0 and os.path.exists(dest_path):
            logger.info(f"Downloaded to {dest_path}")
            return True
        logger.error(f"Download failed: {result.stderr}")
        return False
    except Exception as e:
        logger.error(f"Download error: {e}")
        return False


def _prepare_sysmon_download(progress_callback=None):
    """Download and extract Sysmon (no elevation needed).

    Returns a {dir, exe, config} paths dict whose install PowerShell can be
    folded into the combined elevated script, or None if Sysmon is already
    installed or the download/extract failed. Sysmon is non-fatal for the
    Wazuh install, so None simply means "skip Sysmon".
    """
    if _is_sysmon_installed():
        logger.info("Sysmon already installed, skipping")
        return None

    if progress_callback:
        progress_callback("Downloading Sysmon...")

    # Download and extract to a temp directory (no admin needed)
    tmp_sysmon = os.path.join(tempfile.gettempdir(), "resistine_sysmon")
    os.makedirs(tmp_sysmon, exist_ok=True)

    sysmon_zip = os.path.join(tmp_sysmon, "Sysmon.zip")
    if not _download_file(WINDOWS_SYSMON_ZIP_URL, sysmon_zip, progress_callback, "Downloading Sysmon..."):
        return None

    try:
        with zipfile.ZipFile(sysmon_zip, "r") as zf:
            zf.extractall(tmp_sysmon)
        logger.info(f"Extracted Sysmon to {tmp_sysmon}")
    except Exception as e:
        logger.error(f"Failed to extract Sysmon: {e}")
        return None

    # Determine correct Sysmon executable (64-bit or 32-bit)
    tmp_sysmon_exe = os.path.join(tmp_sysmon, "Sysmon64.exe")
    if not os.path.exists(tmp_sysmon_exe):
        tmp_sysmon_exe = os.path.join(tmp_sysmon, "Sysmon.exe")
        if not os.path.exists(tmp_sysmon_exe):
            logger.error("Sysmon executable not found after extraction")
            return None

    tmp_sysmon_config = os.path.join(tmp_sysmon, "sysmonconfig-export.xml")
    if not _download_file(WINDOWS_SYSMON_CONFIG_URL, tmp_sysmon_config, progress_callback, "Downloading Sysmon config..."):
        return None

    return {"dir": tmp_sysmon, "exe": tmp_sysmon_exe, "config": tmp_sysmon_config}


def _sysmon_install_ps(sysmon):
    """PowerShell that installs Sysmon from a prepared download dict."""
    return (
        f"New-Item -ItemType Directory -Path '{_SYSMON_DIR}' -Force | Out-Null; "
        f"Copy-Item -Path '{sysmon['dir']}\\*' -Destination '{_SYSMON_DIR}' -Recurse -Force; "
        f"& '{sysmon['exe']}' -accepteula -i '{sysmon['config']}'"
    )


def _inject_ossec_localfiles(blocks):
    """Inject one or more <localfile> blocks into ossec.conf under elevation.

    The Wazuh agent restricts ACLs on ossec.conf so a non-admin process can't
    even read it. This helper does the entire read/check/modify/write inside
    a single elevated PowerShell call, producing exactly one UAC prompt for
    the whole batch. Already-present blocks (matched by `marker`) are skipped.

    blocks: list of (marker, xml_block) tuples. `marker` is a substring whose
        presence in ossec.conf means the block is already installed.
    """
    if not blocks:
        return True

    if not os.path.exists(_OSSEC_CONF):
        logger.warning("ossec.conf not found, cannot inject localfile blocks")
        return False

    success, output = _run_privileged(_localfile_injection_ps(blocks))
    if success:
        logger.info("Injected ossec.conf localfile blocks under elevation")
    else:
        logger.error(f"Failed to inject ossec.conf localfile blocks: {output}")
    return success


def _localfile_injection_ps(blocks):
    """Build the elevated PowerShell that injects <localfile> blocks into
    ossec.conf.

    Markers and blocks go through Base64 to dodge any quoting headaches when
    embedded in PowerShell. Used both standalone (via _inject_ossec_localfiles,
    one UAC prompt) and inlined into the combined install script.
    """
    entries_ps = []
    for marker, block in blocks:
        m_b64 = base64.b64encode(marker.encode("utf-8")).decode("ascii")
        b_b64 = base64.b64encode(block.encode("utf-8")).decode("ascii")
        entries_ps.append(
            "    @{ "
            f"Marker = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{m_b64}')); "
            f"Block  = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b_b64}')) "
            "}"
        )
    # Separate array entries with comma + real newline. (A literal backtick-n
    # here is NOT a newline outside a double-quoted string — it's a parse error:
    # "Unexpected token '`n'". That was latent while injection ran in its own
    # elevated call, but it breaks the whole batched install script.)
    entries_ps_str = ",\n".join(entries_ps)

    return (
        f"$conf = '{_OSSEC_CONF}'\n"
        "if (-not (Test-Path $conf)) { throw 'ossec.conf missing' }\n"
        "$utf8NoBom = New-Object System.Text.UTF8Encoding($false)\n"
        "$content = [System.IO.File]::ReadAllText($conf, $utf8NoBom)\n"
        "if (-not $content.Contains('</ossec_config>')) { throw 'closing tag not found in ossec.conf' }\n"
        "$entries = @(\n"
        f"{entries_ps_str}\n"
        ")\n"
        "$changed = $false\n"
        "foreach ($e in $entries) {\n"
        "    if (-not $content.Contains($e.Marker)) {\n"
        "        $content = $content.Replace('</ossec_config>', $e.Block + \"`n</ossec_config>\")\n"
        "        $changed = $true\n"
        "    }\n"
        "}\n"
        "if ($changed) {\n"
        "    [System.IO.File]::WriteAllText($conf, $content, $utf8NoBom)\n"
        f"    $svc = Get-Service -Name '{_SERVICE_NAME}' -ErrorAction SilentlyContinue\n"
        "    if ($svc -and $svc.Status -eq 'Running') {\n"
        f"        Restart-Service -Name '{_SERVICE_NAME}' -Force\n"
        "    }\n"
        "}\n"
    )


def _inject_sysmon_config():
    """Add Sysmon eventchannel monitoring to ossec.conf (UAC prompt)."""
    return _inject_ossec_localfiles([
        ("Microsoft-Windows-Sysmon/Operational", _SYSMON_LOCALFILE_BLOCK),
    ])


def inject_defender_config():
    """Add Windows Defender eventchannel monitoring to ossec.conf (UAC prompt)."""
    return _inject_ossec_localfiles([
        ("Microsoft-Windows-Windows Defender/Operational", _DEFENDER_LOCALFILE_BLOCK),
    ])


def download_package(progress_callback=None):
    """Download the Wazuh MSI to a temporary directory.

    Returns the local path on success, or None on failure.
    """
    url = get_package_url()
    tmp_dir = tempfile.mkdtemp(prefix="wazuh_")
    msi_path = os.path.join(tmp_dir, "wazuh-agent.msi")

    if _download_file(url, msi_path, progress_callback, "Downloading Wazuh agent..."):
        return msi_path
    return None


def start_agent():
    """Start the Wazuh agent Windows service."""
    if get_agent_status() == "Running":
        return True

    # Restore key if missing
    if os.path.exists(_KEY_BACKUP) and not os.path.exists(_CLIENT_KEYS):
        restore_cmd = (
            f"Copy-Item -Path '{_KEY_BACKUP}' -Destination '{_CLIENT_KEYS}' -Force"
        )
        _run_privileged(restore_cmd)

    success, output = _run_privileged(f"NET START {_SERVICE_NAME}")
    if success:
        logger.info("Wazuh agent started")
    else:
        logger.error(f"Failed to start agent: {output}")
    return success


def stop_agent():
    """Stop the Wazuh agent Windows service."""
    if not is_agent_installed():
        return True

    success, output = _run_privileged(f"NET STOP {_SERVICE_NAME}")

    # Verify stopped
    if get_agent_status() == "Running":
        logger.warning(get_text("wazuh.agent.wazuh_functions_windows.service_still_running_after_net"))
        _run_privileged(f"Stop-Service -Name '{_SERVICE_NAME}' -Force")

    stopped = get_agent_status() != "Running"
    if stopped:
        logger.info("Wazuh agent stopped")
    else:
        logger.error("Failed to stop Wazuh agent")
    return stopped


def restore_client_key_if_needed():
    """Restore client.keys from backup if missing, then restart the agent."""
    if needs_reenrollment():
        logger.info("[WAZUH] Skipping key restore — enrolled under different email")
        return False

    if not os.path.exists(_KEY_BACKUP):
        logger.info("No client.keys backup found")
        return True

    # Only restore if missing
    script = (
        f"if (-not (Test-Path '{_CLIENT_KEYS}')) {{ "
        f"  Copy-Item -Path '{_KEY_BACKUP}' -Destination '{_CLIENT_KEYS}' -Force; "
        f"  Restart-Service -Name '{_SERVICE_NAME}'; "
        f"  Write-Output 'KEY_RESTORED' "
        f"}} else {{ "
        f"  Write-Output 'KEY_OK' "
        f"}}"
    )
    success, output = _run_privileged(script)
    if success:
        if "KEY_RESTORED" in output:
            logger.info("Restored client.keys from backup and restarted agent")
        else:
            logger.info("client.keys already present")
    return success


_ENROLL_PS_TEMPLATE = r"""
$rsConf = '__CONF__'
$rsAuth = '__AUTH__'
$rsToken = '__TOKEN__'
$rsResult = '__RESULT__'
$rsName = '__NAME__'
$rsGroups = '__GROUPS__'
$rsEnrolled = $false
$rsReason = 'enroll_failed'
function Set-RsConf {
    # Only edit inside <enrollment>...</enrollment>: other modules have tags of
    # the same name (syscollector's <groups>yes</groups>) that must stay.
    if (-not (Test-Path $rsConf)) { return }
    $enc = New-Object System.Text.UTF8Encoding($false)
    $c = [System.IO.File]::ReadAllText($rsConf, $enc)
    $m = [regex]::Match($c, '(?s)<enrollment>.*?</enrollment>')
    if (-not $m.Success) {
        $block = "<enrollment>`r`n      <agent_name>$rsName</agent_name>`r`n      <groups>$rsGroups</groups>`r`n    </enrollment>"
        $c = ([regex]'</agent>').Replace($c, "  $block`r`n  </agent>", 1)
    } else {
        $b = $m.Value
        if ($b -match '<agent_name>') {
            $b = $b -replace '<agent_name>[^<]*</agent_name>', "<agent_name>$rsName</agent_name>"
        } else {
            $b = $b -replace '<enrollment>', "<enrollment>`r`n      <agent_name>$rsName</agent_name>"
        }
        if ($b -match '<groups>') {
            $b = $b -replace '<groups>[^<]*</groups>', "<groups>$rsGroups</groups>"
        } else {
            $b = $b -replace '<enrollment>', "<enrollment>`r`n      <groups>$rsGroups</groups>"
        }
        $c = $c.Substring(0, $m.Index) + $b + $c.Substring($m.Index + $m.Length)
    }
    [System.IO.File]::WriteAllText($rsConf, $c, $enc)
}
if (-not (Test-Path $rsAuth)) {
    $rsReason = 'agent_auth_missing'
} else {
    Remove-Item -Path '__KEYS__' -Force -ErrorAction SilentlyContinue
    Set-RsConf
    for ($i = 1; $i -le __MAX__; $i++) {
        $rsOut = (& $rsAuth __FORCE__--token-file $rsToken 2>&1 | Out-String)
        $rsRc = $LASTEXITCODE
        if ($rsRc -eq 0) { $rsEnrolled = $true; break }
        # The name comes from wazuh-api and must be used as-is: no renaming.
        if ($rsOut -match '9008|duplicate.*name') { $rsReason = 'duplicate_name'; break }
        if ($rsRc -eq 2) { $rsReason = 'token_rejected'; break }
        if ($rsRc -eq 4) {
            if ($rsGroups -ne '__DEFAULT__') { $rsGroups = '__DEFAULT__'; Set-RsConf; continue }
            $rsReason = 'enrollment_refused'
            break
        }
        if ($rsRc -eq 3) { $rsReason = 'ca_not_established' } else { $rsReason = "enroll_rc_$rsRc" }
        if ($rsOut -match 'onnection refused|nreachable|nable to connect|timed out|esolve') {
            $rsReason = 'manager_unreachable'
        }
        Start-Sleep -Seconds 3
    }
}
Remove-Item -Path $rsToken -Force -ErrorAction SilentlyContinue
if ($rsEnrolled) {
    $rsLine = "ENROLL_RESULT=__ENROLLED__ NAME=$rsName GROUPS=$rsGroups"
} else {
    $rsLine = "ENROLL_RESULT=__FAILED__ REASON=$rsReason NAME=$rsName GROUPS=$rsGroups"
}
Set-Content -Path $rsResult -Value $rsLine -Encoding ascii
"""


def _enroll_ps(token_file, result_file, agent_name, groups, force=False):
    """PowerShell that enrolls the agent with wazuh-agent-auth --token-file.

    Mirrors enrollment.build_posix_enroll_script: pins <agent_name>/<groups>
    in ossec.conf, retries transient errors, falls back to the default group
    when the manager refuses the group list, stops on a duplicate name (the
    name comes from wazuh-api and is never changed), deletes the token file,
    and writes one ENROLL_RESULT line to ``result_file`` (the
    elevated process's stdout is not captured, so the result goes to a file).
    Sets $rsEnrolled for the steps that follow in the same script.
    """
    if not enrollment.is_safe_name(agent_name):
        raise ValueError(f"unsafe agent name: {agent_name!r}")
    if not all(enrollment.is_safe_name(g) for g in groups.split(",")):
        raise ValueError(f"unsafe group list: {groups!r}")
    for path in (token_file, result_file):
        if "'" in path:
            raise ValueError(f"unsupported path: {path!r}")
    replacements = {
        "__CONF__": _OSSEC_CONF,
        "__AUTH__": _AGENT_AUTH,
        "__TOKEN__": token_file,
        "__RESULT__": result_file,
        "__KEYS__": _CLIENT_KEYS,
        "__NAME__": agent_name,
        "__GROUPS__": groups,
        "__DEFAULT__": WAZUH_DEFAULT_GROUP,
        "__MAX__": str(enrollment.MAX_ENROLL_ATTEMPTS),
        "__FORCE__": "--force-enroll " if force else "",
        "__ENROLLED__": enrollment.RESULT_ENROLLED,
        "__FAILED__": enrollment.RESULT_FAILED,
    }
    ps = _ENROLL_PS_TEMPLATE
    for key, value in replacements.items():
        ps = ps.replace(key, value)
    return ps


def _new_result_file():
    """Path (in the user's temp dir) for the elevated script's ENROLL_RESULT."""
    fd, path = tempfile.mkstemp(prefix="resistine-wazuh-", suffix=".result")
    os.close(fd)
    return path


def _read_result_file(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return enrollment.parse_enroll_result(f.read())
    except OSError:
        return enrollment.parse_enroll_result("")
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def reenroll_agent():
    """Enroll the installed agent again with a fresh wazuh-api grant.

    Used when the agent is Running but never reaches ``connected`` (e.g. the
    old agent was deleted server-side after a reinstall, invalidating the
    reused key). Requests a new grant, wipes the local key + backup, enrolls
    under the returned agent_name with --force-enroll, restarts the service
    and confirms the result. Returns (ok, msg).
    """
    if not is_agent_installed():
        return (False, "Wazuh agent is not installed")

    try:
        grant = api_enrollment.begin()
    except EnrollmentError as e:
        return (False, e.reason)

    ok, reason = False, ""
    token_file = enrollment.write_token_file()
    result_file = _new_result_file()
    try:
        if not token_file:
            reason = "token_file_failed"
            return (False, reason)
        script = "\n".join([
            f"Stop-Service -Name '{_SERVICE_NAME}' -Force -ErrorAction SilentlyContinue",
            f"Remove-Item -Path '{_KEY_BACKUP}' -Force -ErrorAction SilentlyContinue",
            _enroll_ps(token_file, result_file, grant.agent_name, grant.groups_csv,
                       force=True),
            "if ($rsEnrolled) {",
            f"    New-Item -ItemType Directory -Path (Split-Path '{_KEY_BACKUP}') -Force | Out-Null",
            f"    Copy-Item '{_CLIENT_KEYS}' '{_KEY_BACKUP}' -Force",
            f"    Start-Service -Name '{_SERVICE_NAME}'",
            "}",
        ])
        success, output = _run_privileged(script)
        result = _read_result_file(result_file)
        if result["result"] == enrollment.RESULT_ENROLLED:
            settings.set("wazuh", "agent_name", grant.agent_name)
            logger.info(f"Wazuh re-enrolled as {grant.agent_name}")
            ok = True
            return (True, f"Re-enrolled as {grant.agent_name}")
        reason = result["reason"] or "enroll_failed"
        logger.error(f"Wazuh re-enroll failed: result={result} output={output!r}")
        return (False, reason)
    finally:
        enrollment.remove_token_file(token_file)
        enrollment.remove_token_file(result_file)
        api_enrollment.finish(grant, ok, reason)


def remove_agent(wipe_keys: bool = False):
    """Stop and uninstall the Wazuh agent.

    When ``wipe_keys=True`` (used on user logout) the persistent client.keys
    backup is also deleted so the next user starts with a clean enrollment.
    """
    if not is_agent_installed() and not (wipe_keys and os.path.exists(_KEY_BACKUP)):
        return True

    backup_dir = os.path.dirname(_KEY_BACKUP)
    if wipe_keys:
        key_phase = (
            f"if (Test-Path '{_KEY_BACKUP}') {{ Remove-Item -Force '{_KEY_BACKUP}' }}; "
        )
    else:
        key_phase = (
            f"New-Item -ItemType Directory -Path '{backup_dir}' -Force | Out-Null; "
            f"if (Test-Path '{_CLIENT_KEYS}') {{ Copy-Item '{_CLIENT_KEYS}' '{_KEY_BACKUP}' -Force }}; "
        )

    script = (
        f"NET STOP {_SERVICE_NAME} 2>$null; "
        f"{key_phase}"
        # Uninstall via MSI product code lookup
        f"$app = Get-WmiObject -Class Win32_Product | Where-Object {{ $_.Name -like '*Wazuh*' }}; "
        f"if ($app) {{ $app.Uninstall() }}; "
        # Fallback: remove directory
        f"if (Test-Path '{WINDOWS_WAZUH_DIR}') {{ Remove-Item -Recurse -Force '{WINDOWS_WAZUH_DIR}' }}"
    )
    success, output = _run_privileged(script, timeout=300)
    if success:
        logger.info(f"Wazuh agent removed successfully (wipe_keys={wipe_keys})")
    else:
        logger.error(f"Failed to remove agent: {output}")
    return success


def _build_install_script(sysmon, msi_path, agent_name, agent_group, backup_dir,
                          token_file, result_file):
    """Assemble ONE elevated PowerShell script for every privileged install step.

    Batching the Sysmon install, the Wazuh MSI, the ossec.conf localfile
    injection, enrollment, key backup and service start into a single
    elevated invocation means the user approves UAC once instead of ~8 times.
    Each step is wrapped in its own try/catch so a soft failure in one (e.g.
    Sysmon) can't abort the rest; the enrollment outcome is written to
    ``result_file`` and verified in Python afterwards.

    msiexec runs under Start-Process -Wait so the package fully installs
    (creating ossec.conf, wazuh-agent-auth.exe and the service) before the
    steps that depend on it run.

    ``agent_group`` is the comma-separated enrollment group list.
    """
    def _guard(ps):
        return f"try {{\n{ps}\n}} catch {{ }}"

    # msiexec args as a PowerShell ARRAY so Start-Process quotes each element
    # itself. Passing a single pre-joined string makes Start-Process re-split on
    # spaces, which corrupts an MSI path that contains spaces (e.g. a user named
    # "Jane Doe"). Property values are space-free; the package path is its own
    # element so its spaces survive.
    #
    # Wazuh 5.0: only name + groups are passed. WAZUH_ENROLLMENT_TOKEN is NOT,
    # so the MSI installs without enrolling (and the token never appears on a
    # command line); the enrollment step below enrolls with the token file.
    msi_args = ",".join([
        "'/i'",
        f"'{msi_path}'",
        "'/qn'",
        f"'WAZUH_AGENT_NAME={agent_name}'",
        f"'WAZUH_AGENT_GROUP={agent_group}'",
    ])

    parts = ["$ErrorActionPreference = 'Continue'", "$rsEnrolled = $false"]

    # Sysmon (optional — folded in only if it downloaded successfully).
    if sysmon:
        parts.append(_guard(_sysmon_install_ps(sysmon)))

    # Wazuh MSI — wait for full completion before configuring/enrolling.
    parts.append(_guard(
        f"Start-Process -FilePath 'msiexec.exe' -Wait -ArgumentList @({msi_args})"
    ))

    # Make sure the service is stopped so the final Start-Service loads the
    # freshly enrolled client.keys.
    parts.append(_guard(
        f"Stop-Service -Name '{_SERVICE_NAME}' -Force -ErrorAction SilentlyContinue"
    ))

    # Inject Sysmon + Defender eventchannel monitoring.
    parts.append(_guard(_localfile_injection_ps([
        ("Microsoft-Windows-Sysmon/Operational", _SYSMON_LOCALFILE_BLOCK),
        ("Microsoft-Windows-Windows Defender/Operational", _DEFENDER_LOCALFILE_BLOCK),
    ])))

    # Enroll with the token (writes client.keys, deletes the token file,
    # writes the ENROLL_RESULT line).
    parts.append(_guard(_enroll_ps(token_file, result_file, agent_name, agent_group)))

    # Back up client.keys and start the service — only with a key: an agent
    # that never enrolled can't connect anyway.
    parts.append(_guard(
        "if ($rsEnrolled) {\n"
        f"    New-Item -ItemType Directory -Path '{backup_dir}' -Force | Out-Null\n"
        f"    if (Test-Path '{_CLIENT_KEYS}') {{ Copy-Item '{_CLIENT_KEYS}' '{_KEY_BACKUP}' -Force }}\n"
        f"    Start-Service -Name '{_SERVICE_NAME}'\n"
        "}"
    ))

    # Belt and braces: never leave the token behind.
    parts.append(f"Remove-Item -Path '{token_file}' -Force -ErrorAction SilentlyContinue")

    return "\n\n".join(parts)


def full_install(progress_callback=None):
    """Install the Wazuh agent (and Sysmon) in a SINGLE elevation prompt.

    All downloads run unprivileged first; then every privileged step is batched
    into one elevated PowerShell invocation (see _build_install_script), so the
    user approves UAC just once instead of ~8 times.
    """
    def _p(msg):
        if progress_callback:
            progress_callback(msg)

    # --- Unprivileged downloads (no prompt) ---
    sysmon = _prepare_sysmon_download(progress_callback)

    _p("Downloading Wazuh agent...")
    msi_path = download_package(progress_callback)
    if not msi_path:
        _p("Download failed")
        return False

    # One wazuh-api request per install attempt — made after the download so
    # a failed download doesn't use one up. Returns the token (written to the
    # local token file), the agent name and the groups to enroll with.
    _p("Requesting enrollment from the Resistine server...")
    try:
        grant = api_enrollment.begin()
    except EnrollmentError as e:
        logger.error(f"[WAZUH] Install aborted: enrollment request failed ({e.reason})")
        _p(f"Installation failed: {e.reason}")
        return False

    backup_dir = os.path.dirname(_KEY_BACKUP)
    ok, reason = False, ""
    token_file = enrollment.write_token_file()
    result_file = _new_result_file()
    try:
        if not token_file:
            reason = "token_file_failed"
            _p(f"Installation failed: {reason}")
            return False

        # --- Single elevated batch: one UAC prompt for the whole install ---
        _p("Installing — please approve the administrator prompt...")
        script = _build_install_script(
            sysmon, msi_path, grant.agent_name, grant.groups_csv, backup_dir,
            token_file, result_file)
        success, output = _run_privileged(script, timeout=600)
        result = _read_result_file(result_file)
        logger.info(f"[WAZUH] combined install ok={success} enrollment={result} "
                    f"output={output!r}")

        if not is_agent_installed():
            reason = "install_failed"
            logger.error(f"Install failed (agent not present): {output}")
            _p(get_text("wazuh.installation_failed"))
            return False

        if result["result"] != enrollment.RESULT_ENROLLED:
            reason = result["reason"] or "enroll_failed"
            logger.error(f"[WAZUH] Agent installed but enrollment failed: {reason}")
            _p(f"Installation failed: {reason}")
            return False

        # --- Unprivileged verify (no prompt) ---
        # Start-Service can return while the service is still START_PENDING,
        # so poll briefly until it actually reports Running.
        _p("Starting Wazuh agent...")
        for _ in range(15):
            if get_agent_status() == "Running":
                break
            time.sleep(1)

        if get_agent_status() == "Running":
            logger.info("Wazuh agent installed and running")
        else:
            logger.warning(get_text("wazuh.agent.wazuh_functions_windows.agent_installed_but_not_yet"))

        settings.set("wazuh", "enrolled_email", settings.get("auth", "email", ""))
        settings.set("wazuh", "agent_name", grant.agent_name)
        ok = True
        _p("Confirming with the Resistine server...")
    finally:
        enrollment.remove_token_file(token_file)
        enrollment.remove_token_file(result_file)
        # Always report the result; on "ok" this waits (up to ~60 s) until the
        # manager sees the agent and has fixed its groups if needed.
        api_enrollment.finish(grant, ok, reason)

    _p("Wazuh agent installed and running" if get_agent_status() == "Running"
       else "Wazuh agent installed (may need manual start)")
    logger.info("Wazuh full install completed successfully")
    return True
