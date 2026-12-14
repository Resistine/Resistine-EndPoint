"""
Integration tests for scripts/wazuh-postinstall-darwin.sh (Wazuh 5.0 agent).

Drives the real shell script with fake `installer`, `security`, `launchctl`,
`wazuh-agent-auth`, and `wazuh-control` binaries injected via the override
env-vars the script reads (INSTALLER_BIN, AGENT_AUTH_BIN, …). ossec.conf is
edited with the real perl, as on macOS.

The script must:
  - enroll with `wazuh-agent-auth --token-file` and always delete the token
  - stop on a duplicate agent name (error 9008): the name comes from wazuh-api
  - fall back to the "default" group when the manager refuses the group list
    (the user's group doesn't exist on the manager yet)
  - fail fast on a rejected token
  - on persistent enrollment failure, abort *before* launchctl bootstrap
    so we never throttle a daemon that has no client.keys
  - retry launchctl bootstrap on transient I/O errors
"""
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

# Real 5.0 ossec.conf also has <groups> under syscollector; it must stay.
_SYSCOLLECTOR = (
    '  <wodle name="syscollector">\n'
    "    <groups>yes</groups>\n"
    "  </wodle>\n"
)

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "wazuh-postinstall-darwin.sh"

# Skip on Windows runners — the script is bash-only.
pytestmark = pytest.mark.skipif(
    sys.platform.startswith("win"), reason="bash script — POSIX only"
)


def _fake_bin(path: Path, body: str) -> None:
    path.write_text("#!/bin/bash\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


@pytest.fixture
def harness(tmp_path, allow_subprocess):  # noqa: ARG001 — opts out of the subprocess block
    """Build a fake environment for one run of the postinstall script."""
    bins = tmp_path / "bin"
    bins.mkdir()

    pkg = tmp_path / "wazuh-agent.pkg"
    pkg.write_text("fake")

    ossec_conf = tmp_path / "ossec.conf"
    ossec_conf.write_text(
        "<ossec_config>\n"
        "  <agent>\n"
        "    <enrollment>\n"
        "      <agent_name>placeholder</agent_name>\n"
        "      <groups>placeholder</groups>\n"
        "    </enrollment>\n"
        "  </agent>\n"
        + _SYSCOLLECTOR +
        "</ossec_config>\n"
    )

    token_file = tmp_path / "enroll.token"
    token_file.write_text("FAKE-ENROLLMENT-TOKEN\n")

    client_keys = tmp_path / "client.keys"
    key_backup = tmp_path / "key_backup" / "wazuh_client.keys"
    plist = tmp_path / "com.wazuh.agent.plist"
    plist.write_text("<plist/>")
    installer_plist = tmp_path / "com.resistine.wazuh-installer.plist"

    status_file = tmp_path / "install.status"
    log_file = tmp_path / "install.log"

    # Sentinel files the fake binaries write to record calls.
    launchctl_calls = tmp_path / "launchctl.calls"
    agent_auth_calls = tmp_path / "agent_auth.calls"

    # Defaults: every fake succeeds; tests override AGENT_AUTH_BODY /
    # LAUNCHCTL_BODY before invoking the script.
    _fake_bin(bins / "installer", 'exit 0\n')
    _fake_bin(bins / "security", 'exit 0\n')
    _fake_bin(bins / "wazuh-control", 'exit 0\n')

    return {
        "tmp_path": tmp_path,
        "bins": bins,
        "pkg": pkg,
        "ossec_conf": ossec_conf,
        "token_file": token_file,
        "client_keys": client_keys,
        "key_backup": key_backup,
        "plist": plist,
        "installer_plist": installer_plist,
        "status_file": status_file,
        "log_file": log_file,
        "launchctl_calls": launchctl_calls,
        "agent_auth_calls": agent_auth_calls,
    }


def _install_agent_auth_script(harness, body: str) -> None:
    """Install a fake wazuh-agent-auth that runs *body*. Body has access to:
      $AGENT_AUTH_CALLS - path to append call records to
      $CLIENT_KEYS      - path where it should write the key on success
      $OSSEC_CONF       - the ossec.conf being enrolled from
      $@                - the argv wazuh-agent-auth was invoked with
    Each call record also captures the <agent_name>/<groups> in ossec.conf
    at the moment of the call.
    """
    script = (
        f'AGENT_AUTH_CALLS={shquote(str(harness["agent_auth_calls"]))}\n'
        f'CLIENT_KEYS={shquote(str(harness["client_keys"]))}\n'
        f'OSSEC_CONF={shquote(str(harness["ossec_conf"]))}\n'
        'name=$(grep -o "<agent_name>[^<]*" "$OSSEC_CONF" | cut -d">" -f2)\n'
        'groups=$(grep -o "<groups>[^<]*" "$OSSEC_CONF" | head -1 | cut -d">" -f2)\n'
        'echo "call: $* name=$name groups=$groups" >> "$AGENT_AUTH_CALLS"\n'
        + body
    )
    _fake_bin(harness["bins"] / "wazuh-agent-auth", script)


def _install_launchctl_script(harness, body: str) -> None:
    script = (
        f'LAUNCHCTL_CALLS={shquote(str(harness["launchctl_calls"]))}\n'
        'echo "call: $*" >> "$LAUNCHCTL_CALLS"\n'
        + body
    )
    _fake_bin(harness["bins"] / "launchctl", script)


def shquote(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def _run(harness, extra_env=None, groups="default,drake-gmail.com"):
    env = os.environ.copy()
    env.update({
        "INSTALLER_BIN": str(harness["bins"] / "installer"),
        "PERL_BIN": shutil.which("perl") or "/usr/bin/perl",
        "SECURITY_BIN": str(harness["bins"] / "security"),
        "LAUNCHCTL_BIN": str(harness["bins"] / "launchctl"),
        "AGENT_AUTH_BIN": str(harness["bins"] / "wazuh-agent-auth"),
        "WAZUH_CONTROL_BIN": str(harness["bins"] / "wazuh-control"),
        "OSSEC_CONF_OVERRIDE": str(harness["ossec_conf"]),
        "CLIENT_KEYS_OVERRIDE": str(harness["client_keys"]),
        "KEY_BACKUP_OVERRIDE": str(harness["key_backup"]),
        "PLIST_OVERRIDE": str(harness["plist"]),
        "INSTALLER_PLIST_OVERRIDE": str(harness["installer_plist"]),
        # Keep retries cheap — script otherwise sleeps for many seconds.
        "BOOTSTRAP_SETTLE_SECONDS": "0",
        "BOOTSTRAP_RETRY_BACKOFF_SECONDS": "0",
        "ENROLL_RETRY_SECONDS": "0",
    })
    if extra_env:
        env.update(extra_env)

    cmd = [
        "bash", str(SCRIPT),
        "--pkg-path", str(harness["pkg"]),
        "--agent-name", "MacBook-AABB",
        "--agent-group", groups,
        "--token-file", str(harness["token_file"]),
        "--status-file", str(harness["status_file"]),
        "--log-file", str(harness["log_file"]),
    ]
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60)


def _read_status(harness) -> dict:
    return json.loads(harness["status_file"].read_text())


def _calls(harness) -> list:
    return harness["agent_auth_calls"].read_text().strip().splitlines()


_KEY_OK = 'printf "agent key" > "$CLIENT_KEYS"\nexit 0\n'


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

@pytest.mark.unit
class TestSuccessPath:
    def test_first_try_enrollment_succeeds(self, harness):
        _install_agent_auth_script(harness, _KEY_OK)
        _install_launchctl_script(harness, 'exit 0\n')

        result = _run(harness)
        assert result.returncode == 0, result.stderr
        status = _read_status(harness)
        assert status == {
            "status": "success",
            "step": "done",
            "enrollment": "enrolled",
            "agent_name": "MacBook-AABB",
            "groups": "default,drake-gmail.com",
        }
        calls = _calls(harness)
        assert len(calls) == 1
        # Enrolled from the token file with the pinned name + both groups.
        assert f"--token-file {harness['token_file']}" in calls[0]
        assert "name=MacBook-AABB groups=default,drake-gmail.com" in calls[0]
        # client.keys was backed up
        assert harness["key_backup"].exists()

    def test_syscollector_groups_untouched(self, harness):
        """Regression: rewriting syscollector's <groups>yes</groups> made the
        agent exit with a configuration error."""
        _install_agent_auth_script(harness, _KEY_OK)
        _install_launchctl_script(harness, 'exit 0\n')
        assert _run(harness).returncode == 0
        conf = harness["ossec_conf"].read_text()
        assert "<groups>yes</groups>" in conf
        assert conf.count("<groups>default,drake-gmail.com</groups>") == 1

    def test_token_file_is_deleted(self, harness):
        _install_agent_auth_script(harness, _KEY_OK)
        _install_launchctl_script(harness, 'exit 0\n')
        assert _run(harness).returncode == 0
        assert not harness["token_file"].exists()

    def test_inserts_enrollment_tags_when_package_wrote_none(self, harness):
        harness["ossec_conf"].write_text(
            "<ossec_config>\n  <agent>\n  </agent>\n" + _SYSCOLLECTOR + "</ossec_config>\n")
        _install_agent_auth_script(harness, _KEY_OK)
        _install_launchctl_script(harness, 'exit 0\n')

        assert _run(harness).returncode == 0
        conf = harness["ossec_conf"].read_text()
        assert "<agent_name>MacBook-AABB</agent_name>" in conf
        assert "<groups>default,drake-gmail.com</groups>" in conf
        assert conf.index("<enrollment>") < conf.index("</agent>")
        assert "<groups>yes</groups>" in conf

    def test_enable_runs_before_bootstrap(self, harness):
        """Regression test: the uninstall path issues `launchctl disable
        system/com.wazuh.agent` to dodge Wazuh's anti-tampering kernel module.
        The disabled flag persists across reboots, so every subsequent
        bootstrap fails with "5: Input/output error" until something re-enables
        the label. The postinstall script MUST issue `launchctl enable` before
        its bootstrap call, or fresh installs after an uninstall stay dead."""
        _install_agent_auth_script(harness, _KEY_OK)
        _install_launchctl_script(harness, 'exit 0\n')

        result = _run(harness)
        assert result.returncode == 0, result.stderr

        calls = harness["launchctl_calls"].read_text().splitlines()
        enable_idx = next(
            (i for i, c in enumerate(calls)
             if c.startswith("call: enable system/com.wazuh.agent")), None
        )
        bootstrap_idx = next(
            (i for i, c in enumerate(calls) if c.startswith("call: bootstrap")),
            None,
        )
        assert enable_idx is not None, (
            "launchctl enable was never invoked — disabled-after-uninstall "
            f"state will block install. Calls: {calls}"
        )
        assert bootstrap_idx is not None
        assert enable_idx < bootstrap_idx, (
            "launchctl enable must precede the first bootstrap call"
        )


@pytest.mark.unit
class TestArgumentValidation:
    @pytest.mark.parametrize("groups", ["default;rm -rf /", "default,", ",default", "a b"])
    def test_rejects_unsafe_group_list(self, harness, groups):
        _install_agent_auth_script(harness, _KEY_OK)
        result = _run(harness, groups=groups)
        assert result.returncode == 1
        assert "Invalid agent group" in result.stderr
        assert not harness["agent_auth_calls"].exists()

    def test_missing_token_file_aborts(self, harness):
        harness["token_file"].unlink()
        _install_agent_auth_script(harness, _KEY_OK)
        result = _run(harness)
        assert result.returncode == 1
        assert not harness["agent_auth_calls"].exists()


_DUPLICATE = (
    'echo "wazuh-agent-auth: ERROR 9008: Duplicate agent name: MacBook-AABB"\n'
    'exit 4\n'
)


@pytest.mark.unit
class TestDuplicateName:
    def test_duplicate_name_fails_without_renaming(self, harness):
        # The name comes from wazuh-api and must be used as-is.
        _install_agent_auth_script(harness, _DUPLICATE)
        _install_launchctl_script(harness, 'exit 0\n')

        result = _run(harness)
        assert result.returncode == 1
        status = _read_status(harness)
        assert status["error"] == "duplicate_name"
        assert status["attempted_name"] == "MacBook-AABB"
        assert len(_calls(harness)) == 1

    def test_all_attempts_duplicate_aborts_before_launchd(self, harness):
        _install_agent_auth_script(harness, _DUPLICATE)
        _install_launchctl_script(harness, 'exit 0\n')

        result = _run(harness)
        assert result.returncode == 1
        status = _read_status(harness)
        assert status["status"] == "failed"
        assert status["step"] == "enrollment"
        assert status["error"] == "duplicate_name"
        # The crucial guarantee: launchctl was NEVER invoked.
        assert not harness["launchctl_calls"].exists()
        assert not harness["token_file"].exists()


_REFUSED = 'echo "wazuh-agent-auth: enrollment refused"\nexit 4\n'


@pytest.mark.unit
class TestGroupFallback:
    def test_falls_back_to_default_when_user_group_refused(self, harness):
        # Refused while the user's group is listed; accepted with default only.
        _install_agent_auth_script(harness, f'''
if [ "$groups" != "default" ]; then
{_REFUSED}fi
{_KEY_OK}''')
        _install_launchctl_script(harness, 'exit 0\n')

        result = _run(harness)
        assert result.returncode == 0, result.stderr
        status = _read_status(harness)
        assert status["status"] == "success"
        assert status["groups"] == "default"
        calls = _calls(harness)
        assert len(calls) == 2
        assert "groups=default,drake-gmail.com" in calls[0]
        assert calls[1].endswith("groups=default")
        assert "<groups>default</groups>" in harness["ossec_conf"].read_text()

    def test_refused_with_default_only_fails(self, harness):
        _install_agent_auth_script(harness, _REFUSED)
        _install_launchctl_script(harness, 'exit 0\n')

        result = _run(harness)
        assert result.returncode == 1
        status = _read_status(harness)
        assert status["error"] == "enrollment_refused"
        assert len(_calls(harness)) == 2  # user groups, then default only
        assert not harness["launchctl_calls"].exists()

    def test_default_only_install_never_retries_groups(self, harness):
        _install_agent_auth_script(harness, _REFUSED)
        _install_launchctl_script(harness, 'exit 0\n')

        result = _run(harness, groups="default")
        assert result.returncode == 1
        assert _read_status(harness)["error"] == "enrollment_refused"
        assert len(_calls(harness)) == 1


@pytest.mark.unit
class TestTokenRejected:
    def test_rejected_token_fails_fast(self, harness):
        _install_agent_auth_script(harness,
            'echo "wazuh-agent-auth: token rejected"\nexit 2\n')
        _install_launchctl_script(harness, 'exit 0\n')

        result = _run(harness)
        assert result.returncode == 1
        status = _read_status(harness)
        assert status["error"] == "token_rejected"
        assert len(_calls(harness)) == 1
        assert not harness["launchctl_calls"].exists()
        assert not harness["token_file"].exists()


@pytest.mark.unit
class TestManagerUnreachable:
    @pytest.mark.parametrize("agent_auth_stderr", [
        "Unable to connect to dashboard.resisti.net:1517",
        "Connection refused",
        "Network is unreachable",
    ])
    def test_unreachable_manager_retries_then_aborts_with_reason(
        self, harness, agent_auth_stderr
    ):
        _install_agent_auth_script(harness, f'''
echo {shquote(agent_auth_stderr)}
exit 1
''')
        _install_launchctl_script(harness, 'exit 0\n')

        result = _run(harness)
        assert result.returncode == 1
        status = _read_status(harness)
        assert status["status"] == "failed"
        assert status["step"] == "enrollment"
        assert status["error"] == "manager_unreachable"
        assert len(_calls(harness)) == 4  # transient: all attempts used
        # No launchd call — agent has no key, so starting it is pointless.
        assert not harness["launchctl_calls"].exists()

    def test_transient_failure_then_success(self, harness):
        _install_agent_auth_script(harness, f'''
n=$(wc -l < "$AGENT_AUTH_CALLS" | tr -d ' ')
if [ "$n" = "1" ]; then echo "Connection refused"; exit 1; fi
{_KEY_OK}''')
        _install_launchctl_script(harness, 'exit 0\n')

        result = _run(harness)
        assert result.returncode == 0, result.stderr
        assert _read_status(harness)["status"] == "success"
        assert len(_calls(harness)) == 2


@pytest.mark.unit
class TestLaunchdRetry:
    def test_transient_bootstrap_failure_retries_then_succeeds(self, harness):
        _install_agent_auth_script(harness, _KEY_OK)
        # bootstrap fails the first 2 attempts, succeeds on the 3rd.
        _install_launchctl_script(harness, '''
if [ "$1" = "bootstrap" ]; then
    n=$(grep -c "^call: bootstrap " "$LAUNCHCTL_CALLS" || true)
    if [ "$n" -lt 3 ]; then
        echo "Bootstrap failed: 5: Input/output error" >&2
        exit 1
    fi
fi
exit 0
''')

        result = _run(harness)
        assert result.returncode == 0, result.stderr
        status = _read_status(harness)
        assert status["status"] == "success"
        # We expect at least 3 bootstrap attempts in the call log.
        bootstrap_calls = [
            line for line in harness["launchctl_calls"].read_text().splitlines()
            if line.startswith("call: bootstrap")
        ]
        assert len(bootstrap_calls) >= 3

    def test_persistent_bootstrap_failure_reports_launchd_error(self, harness):
        _install_agent_auth_script(harness, _KEY_OK)
        _install_launchctl_script(harness, '''
if [ "$1" = "bootstrap" ]; then
    echo "Bootstrap failed: 5: Input/output error" >&2
    exit 1
fi
exit 0
''')

        result = _run(harness)
        assert result.returncode == 1
        status = _read_status(harness)
        assert status["status"] == "failed"
        assert status["step"] == "launchd"
        assert status["error"] == "launchctl bootstrap failed"
        # Detail field should preserve the underlying launchctl output.
        assert "Input/output error" in status.get("detail", "")
