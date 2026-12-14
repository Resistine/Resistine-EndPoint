"""
Unit tests for plugins/wazuh/agent/enrollment.py (Wazuh 5.0 token enrollment).

Covers:
- the local token file (only token source) and the 0600 temp copy
- ENROLL_RESULT parsing
- the POSIX enrollment script, executed with a fake wazuh-agent-auth:
  success, duplicate name (no rename), group fallback, rejected token,
  transient retry, token-file cleanup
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
# Token file (the only token source — written from the wazuh-api answer)
# ---------------------------------------------------------------------------
@pytest.fixture
def config_dir(tmp_path):
    with patch.object(enrollment.settings, "get_config_dir", return_value=str(tmp_path)):
        yield tmp_path


@pytest.mark.unit
class TestLocalTokenFile:
    def test_round_trip(self, config_dir):
        path = enrollment.write_local_token_file("tok-123")
        assert path == str(config_dir / enrollment.TOKEN_FILE_NAME)
        assert enrollment.get_enrollment_token() == "tok-123"
        if not sys.platform.startswith("win"):
            assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        enrollment.remove_local_token_file()
        assert enrollment.get_enrollment_token() is None

    def test_none_when_missing(self, config_dir):
        assert enrollment.get_enrollment_token() is None

    def test_no_env_var_fallback(self, config_dir, monkeypatch):
        # Contract: no manual / hard-coded token sources.
        monkeypatch.setenv("RESISTINE_WAZUH_ENROLLMENT_TOKEN", "from-env")
        assert enrollment.get_enrollment_token() is None

    def test_creates_config_dir(self, tmp_path):
        target = tmp_path / "new" / "Resistine"
        with patch.object(enrollment.settings, "get_config_dir", return_value=str(target)):
            assert enrollment.write_local_token_file("t")
            assert (target / enrollment.TOKEN_FILE_NAME).exists()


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

    def test_reads_local_file_by_default(self, config_dir):
        enrollment.write_local_token_file("from-file")
        path = enrollment.write_token_file()
        try:
            with open(path) as f:
                assert f.read().strip() == "from-file"
        finally:
            enrollment.remove_token_file(path)

    def test_none_without_token(self, config_dir):
        assert enrollment.write_token_file() is None

    def test_remove_tolerates_missing(self, tmp_path):
        enrollment.remove_token_file(str(tmp_path / "nope"))
        enrollment.remove_token_file(None)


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

# Shaped like a real 5.0 ossec.conf: syscollector also has a <groups> tag,
# which must never be touched (it broke agent start-up once).
_SYSCOLLECTOR = """  <wodle name="syscollector">
    <disabled>no</disabled>
    <groups>yes</groups>
  </wodle>
"""
_CONF = """<ossec_config>
  <agent>
    <manager>
      <endpoint>alexa.resisti.net</endpoint>
    </manager>
    <enrollment>
      <agent_name>placeholder</agent_name>
      <groups>placeholder</groups>
    </enrollment>
  </agent>
""" + _SYSCOLLECTOR + """</ossec_config>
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
        'groups=$(grep -o "<groups>[^<]*" "$CONF" | head -1 | cut -d">" -f2)\n'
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

    def test_duplicate_name_fails_without_renaming(self, posix_env):
        # The name comes from wazuh-api and must be used as-is.
        _fake_auth(posix_env, 'echo "ERROR 9008: Duplicate agent name"\nexit 4\n')
        _, parsed = _run_enroll(posix_env)
        assert parsed["result"] == "failed"
        assert parsed["reason"] == "duplicate_name"
        assert parsed["name"] == "host-AB12"
        assert len(_calls(posix_env)) == 1
        assert "<agent_name>host-AB12</agent_name>" in posix_env["conf"].read_text()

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
        posix_env["conf"].write_text(
            "<ossec_config>\n  <agent>\n  </agent>\n" + _SYSCOLLECTOR + "</ossec_config>\n")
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


@pytest.mark.unit
@pytestmark_posix
@pytest.mark.parametrize("edit_cmd", ["perl -pi -e", "sed -i"])
class TestConfEditsStayInEnrollmentBlock:
    """Regression: <groups> also exists under syscollector (<groups>yes</groups>).
    Rewriting it made the agent exit with "Invalid content for tag 'groups' at
    module 'syscollector'"."""

    def _run(self, posix_env, edit_cmd, conf, auth_body):
        if edit_cmd.startswith("sed") and subprocess.run(
                ["sed", "--version"], capture_output=True).returncode != 0:
            pytest.skip("GNU sed not available")
        posix_env["conf"].write_text(conf)
        _fake_auth(posix_env, auth_body)
        script = enrollment.build_posix_enroll_script(
            agent_auth=str(posix_env["auth"]), ossec_conf=str(posix_env["conf"]),
            client_keys=str(posix_env["keys"]), token_file=str(posix_env["token"]),
            agent_name="host-AB12", groups="default,user.example.com", edit_cmd=edit_cmd,
        ).replace("sleep 3", "true")
        out = subprocess.run(["sh", "-c", script], capture_output=True, text=True,
                             timeout=60).stdout
        return enrollment.parse_enroll_result(out), posix_env["conf"].read_text()

    def test_syscollector_groups_untouched(self, posix_env, edit_cmd):
        parsed, conf = self._run(posix_env, edit_cmd, _CONF, _OK)
        assert parsed["result"] == "enrolled"
        assert "<groups>yes</groups>" in conf
        assert conf.count("<groups>default,user.example.com</groups>") == 1
        assert conf.count("<agent_name>host-AB12</agent_name>") == 1

    def test_syscollector_untouched_on_group_fallback(self, posix_env, edit_cmd):
        parsed, conf = self._run(
            posix_env, edit_cmd, _CONF,
            'if [ "$groups" != "default" ]; then exit 4; fi\n' + _OK)
        assert parsed["groups"] == "default"
        assert "<groups>yes</groups>" in conf
        assert conf.count("<groups>default</groups>") == 1

    def test_insert_when_block_missing_keeps_syscollector(self, posix_env, edit_cmd):
        conf_in = "<ossec_config>\n  <agent>\n  </agent>\n" + _SYSCOLLECTOR + "</ossec_config>\n"
        parsed, conf = self._run(posix_env, edit_cmd, conf_in, _OK)
        assert parsed["result"] == "enrolled"
        assert "<groups>yes</groups>" in conf
        block = conf[conf.index("<enrollment>"):conf.index("</enrollment>")]
        assert "<agent_name>host-AB12</agent_name>" in block
        assert "<groups>default,user.example.com</groups>" in block
