"""
Unit tests for plugins/wazuh/agent/enrollment.py (Wazuh 5.0 token enrollment).

Covers:
- token source priority (settings secret > env var > file) and the 0600 temp file
- enrollment group list ("default" + the user's group)
- ENROLL_RESULT parsing
- the POSIX enrollment script, executed with a fake wazuh-agent-auth:
  success, duplicate-name rename, group fallback, rejected token, transient
  retry, token-file cleanup
"""
import os
import shutil
import stat
import subprocess
import sys
from unittest.mock import patch

import pytest

from plugins.wazuh.agent import enrollment


# ---------------------------------------------------------------------------
# Token storage
# ---------------------------------------------------------------------------
@pytest.mark.unit
class TestGetEnrollmentToken:
    def test_settings_secret_wins(self, tmp_path, monkeypatch):
        monkeypatch.setenv(enrollment.TOKEN_ENV_VAR, "from-env")
        (tmp_path / enrollment.TOKEN_FILE_NAME).write_text("from-file")
        with patch.object(enrollment.settings, "get_secret", return_value="from-settings"), \
             patch.object(enrollment.settings, "get_config_dir", return_value=str(tmp_path)):
            assert enrollment.get_enrollment_token() == "from-settings"

    def test_env_var_when_no_setting(self, tmp_path, monkeypatch):
        monkeypatch.setenv(enrollment.TOKEN_ENV_VAR, "  from-env \n")
        (tmp_path / enrollment.TOKEN_FILE_NAME).write_text("from-file")
        with patch.object(enrollment.settings, "get_secret", return_value=None), \
             patch.object(enrollment.settings, "get_config_dir", return_value=str(tmp_path)):
            assert enrollment.get_enrollment_token() == "from-env"

    def test_file_when_no_setting_or_env(self, tmp_path, monkeypatch):
        monkeypatch.delenv(enrollment.TOKEN_ENV_VAR, raising=False)
        (tmp_path / enrollment.TOKEN_FILE_NAME).write_text("from-file\n")
        with patch.object(enrollment.settings, "get_secret", return_value=None), \
             patch.object(enrollment.settings, "get_config_dir", return_value=str(tmp_path)):
            assert enrollment.get_enrollment_token() == "from-file"

    def test_none_when_unset(self, tmp_path, monkeypatch):
        monkeypatch.delenv(enrollment.TOKEN_ENV_VAR, raising=False)
        with patch.object(enrollment.settings, "get_secret", return_value=None), \
             patch.object(enrollment.settings, "get_config_dir", return_value=str(tmp_path)):
            assert enrollment.get_enrollment_token() is None
            assert enrollment.has_enrollment_token() is False

    def test_save_stores_encrypted_secret(self):
        with patch.object(enrollment.settings, "set_secret", return_value=True) as set_secret:
            assert enrollment.save_enrollment_token("  tok  ") is True
        set_secret.assert_called_once_with("wazuh", "enrollment_token", "tok")

    def test_save_rejects_empty(self):
        with patch.object(enrollment.settings, "set_secret") as set_secret:
            assert enrollment.save_enrollment_token("   ") is False
        set_secret.assert_not_called()


@pytest.mark.unit
class TestTokenFile:
    def test_written_private_and_removable(self):
        path = enrollment.write_token_file("secret-token")
        try:
            assert path and os.path.isfile(path)
            with open(path) as f:
                assert f.read().strip() == "secret-token"
            if not sys.platform.startswith("win"):
                assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        finally:
            enrollment.remove_token_file(path)
        assert not os.path.exists(path)

    def test_none_without_token(self):
        with patch.object(enrollment, "get_enrollment_token", return_value=None):
            assert enrollment.write_token_file() is None

    def test_remove_tolerates_missing(self, tmp_path):
        enrollment.remove_token_file(str(tmp_path / "nope"))
        enrollment.remove_token_file(None)


# ---------------------------------------------------------------------------
# Groups + result parsing
# ---------------------------------------------------------------------------
@pytest.mark.unit
class TestBuildEnrollmentGroups:
    def test_default_plus_user_group(self):
        assert enrollment.build_enrollment_groups("user.example.com") == "default,user.example.com"

    @pytest.mark.parametrize("user_group", [None, "", "default"])
    def test_default_only(self, user_group):
        assert enrollment.build_enrollment_groups(user_group) == "default"

    @pytest.mark.parametrize("user_group", ["a b", "x;rm", "a,b", "$(id)"])
    def test_unsafe_user_group_is_dropped(self, user_group):
        assert enrollment.build_enrollment_groups(user_group) == "default"


@pytest.mark.unit
class TestParseEnrollResult:
    def test_enrolled(self):
        out = "noise\nENROLL_RESULT=enrolled NAME=host-1 GROUPS=default,u.x\n"
        assert enrollment.parse_enroll_result(out) == {
            "result": "enrolled", "reason": "", "name": "host-1", "groups": "default,u.x",
        }

    def test_failed(self):
        out = "ENROLL_RESULT=failed REASON=token_rejected NAME=h GROUPS=default"
        parsed = enrollment.parse_enroll_result(out)
        assert parsed["result"] == "failed"
        assert parsed["reason"] == "token_rejected"

    @pytest.mark.parametrize("out", ["", None, "nothing here"])
    def test_missing_line(self, out):
        assert enrollment.parse_enroll_result(out)["result"] == ""


# ---------------------------------------------------------------------------
# POSIX enrollment script (Linux + macOS re-enroll)
# ---------------------------------------------------------------------------
pytestmark_posix = pytest.mark.skipif(
    sys.platform.startswith("win") or shutil.which("sh") is None,
    reason="POSIX shell script",
)

_CONF = """<ossec_config>
  <agent>
    <enrollment>
      <agent_name>placeholder</agent_name>
      <groups>placeholder</groups>
    </enrollment>
  </agent>
</ossec_config>
"""


@pytest.fixture
def posix_env(tmp_path, allow_subprocess):  # noqa: ARG001 — opts out of the subprocess block
    conf = tmp_path / "ossec.conf"
    conf.write_text(_CONF)
    keys = tmp_path / "client.keys"
    keys.write_text("stale key")
    token = tmp_path / "enroll.token"
    token.write_text("TOKEN\n")
    calls = tmp_path / "calls"
    auth = tmp_path / "wazuh-agent-auth"
    return {"tmp": tmp_path, "conf": conf, "keys": keys, "token": token,
            "calls": calls, "auth": auth}


def _fake_auth(env, body):
    env["auth"].write_text(
        "#!/bin/sh\n"
        f"CALLS='{env['calls']}'\n"
        f"KEYS='{env['keys']}'\n"
        f"CONF='{env['conf']}'\n"
        'name=$(grep -o "<agent_name>[^<]*" "$CONF" | cut -d">" -f2)\n'
        'groups=$(grep -o "<groups>[^<]*" "$CONF" | cut -d">" -f2)\n'
        'echo "$* name=$name groups=$groups" >> "$CALLS"\n'
        + body
    )
    env["auth"].chmod(0o755)


def _run_enroll(env, groups="default,user.example.com", name="host-AB12"):
    script = enrollment.build_posix_enroll_script(
        agent_auth=str(env["auth"]),
        ossec_conf=str(env["conf"]),
        client_keys=str(env["keys"]),
        token_file=str(env["token"]),
        agent_name=name,
        groups=groups,
        edit_cmd="perl -pi -e",
    )
    # Retries sleep 3s in production; make them instant here.
    script = script.replace("sleep 3", "true")
    result = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=60)
    return result, enrollment.parse_enroll_result(result.stdout)


def _calls(env):
    return env["calls"].read_text().strip().splitlines()


_OK = 'printf "new key" > "$KEYS"\nexit 0\n'


@pytest.mark.unit
@pytestmark_posix
class TestPosixEnrollScript:
    def test_success_first_try(self, posix_env):
        _fake_auth(posix_env, _OK)
        _, parsed = _run_enroll(posix_env)
        assert parsed == {"result": "enrolled", "reason": "",
                          "name": "host-AB12", "groups": "default,user.example.com"}
        calls = _calls(posix_env)
        assert len(calls) == 1
        assert calls[0].startswith(f"--token-file {posix_env['token']}")
        assert "name=host-AB12 groups=default,user.example.com" in calls[0]
        assert posix_env["keys"].read_text() == "new key"
        assert not posix_env["token"].exists()

    def test_stale_key_removed_before_enrolling(self, posix_env):
        # wazuh-agent-auth refuses while a client.keys exists.
        _fake_auth(posix_env, '[ -e "$KEYS" ] && exit 1\n' + _OK)
        _, parsed = _run_enroll(posix_env)
        assert parsed["result"] == "enrolled"

    def test_group_fallback_to_default(self, posix_env):
        _fake_auth(posix_env,
                   'if [ "$groups" != "default" ]; then echo refused; exit 4; fi\n' + _OK)
        _, parsed = _run_enroll(posix_env)
        assert parsed["result"] == "enrolled"
        assert parsed["groups"] == "default"
        assert len(_calls(posix_env)) == 2
        assert "<groups>default</groups>" in posix_env["conf"].read_text()

    def test_refused_with_default_only(self, posix_env):
        _fake_auth(posix_env, "echo refused\nexit 4\n")
        _, parsed = _run_enroll(posix_env, groups="default")
        assert parsed["result"] == "failed"
        assert parsed["reason"] == "enrollment_refused"
        assert len(_calls(posix_env)) == 1

    def test_duplicate_name_renames(self, posix_env):
        _fake_auth(posix_env,
                   'if [ "$name" = "host-AB12" ]; then echo "ERROR 9008: Duplicate agent name"; exit 4; fi\n'
                   + _OK)
        _, parsed = _run_enroll(posix_env)
        assert parsed["result"] == "enrolled"
        assert parsed["name"].startswith("host-AB12-")
        assert parsed["groups"] == "default,user.example.com"
        assert f"<agent_name>{parsed['name']}</agent_name>" in posix_env["conf"].read_text()

    def test_token_rejected_fails_fast(self, posix_env):
        _fake_auth(posix_env, "echo rejected\nexit 2\n")
        _, parsed = _run_enroll(posix_env)
        assert parsed["result"] == "failed"
        assert parsed["reason"] == "token_rejected"
        assert len(_calls(posix_env)) == 1
        assert not posix_env["token"].exists()

    def test_unreachable_retries_all_attempts(self, posix_env):
        _fake_auth(posix_env, 'echo "Connection refused"\nexit 1\n')
        _, parsed = _run_enroll(posix_env)
        assert parsed["result"] == "failed"
        assert parsed["reason"] == "manager_unreachable"
        assert len(_calls(posix_env)) == enrollment.MAX_ENROLL_ATTEMPTS

    def test_transient_then_success(self, posix_env):
        _fake_auth(posix_env,
                   'n=$(wc -l < "$CALLS" | tr -d " ")\n'
                   'if [ "$n" = "1" ]; then echo "timed out"; exit 1; fi\n' + _OK)
        _, parsed = _run_enroll(posix_env)
        assert parsed["result"] == "enrolled"
        assert len(_calls(posix_env)) == 2

    def test_inserts_tags_when_missing(self, posix_env):
        posix_env["conf"].write_text("<ossec_config>\n  <agent>\n  </agent>\n</ossec_config>\n")
        _fake_auth(posix_env, _OK)
        _, parsed = _run_enroll(posix_env)
        assert parsed["result"] == "enrolled"
        conf = posix_env["conf"].read_text()
        assert "<agent_name>host-AB12</agent_name>" in conf
        assert "<groups>default,user.example.com</groups>" in conf

    @pytest.mark.parametrize("name,groups", [
        ("bad name", "default"),
        ("host", "default;id"),
        ("host", "default,$(id)"),
    ])
    def test_unsafe_values_rejected(self, name, groups):
        with pytest.raises(ValueError):
            enrollment.build_posix_enroll_script(
                agent_auth="a", ossec_conf="c", client_keys="k", token_file="t",
                agent_name=name, groups=groups,
            )


@pytest.mark.unit
@pytestmark_posix
def test_gnu_sed_variant_edits_conf(posix_env):
    """Linux uses `sed -i` (GNU) instead of perl."""
    if subprocess.run(["sed", "--version"], capture_output=True).returncode != 0:
        pytest.skip("GNU sed not available")
    _fake_auth(posix_env, 'if [ "$groups" != "default" ]; then exit 4; fi\n' + _OK)
    script = enrollment.build_posix_enroll_script(
        agent_auth=str(posix_env["auth"]), ossec_conf=str(posix_env["conf"]),
        client_keys=str(posix_env["keys"]), token_file=str(posix_env["token"]),
        agent_name="host-AB12", groups="default,user.example.com",
        edit_cmd="sed -i",
    )
    out = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=60).stdout
    parsed = enrollment.parse_enroll_result(out)
    assert parsed["result"] == "enrolled"
    assert parsed["groups"] == "default"
    assert "<groups>default</groups>" in posix_env["conf"].read_text()
