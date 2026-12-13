"""
Unit tests for the Wazuh 5.0 install/enroll path in
plugins/wazuh/agent/wazuh_functions_linux.py. The wazuh-api grant and the
privileged calls are mocked; the generated script is inspected, not run.
"""
from unittest.mock import patch

import pytest

wl = pytest.importorskip("plugins.wazuh.agent.wazuh_functions_linux")
from plugins.wazuh.agent.api_enrollment import EnrollmentError, Grant  # noqa: E402


def _grant():
    return Grant(request_id="req-1", agent_name="host-AB12-3fa91c07de",
                 groups=["default", "u.x"], token="SECRET-TOKEN-VALUE")


def _run_install(output="ENROLL_RESULT=enrolled NAME=host-AB12-3fa91c07de GROUPS=default,u.x",
                 os_type="deb", messages=None):
    captured = {}

    def fake_run(cmd, timeout=120):
        captured["script"] = cmd[-1]
        return True, output

    cb = messages.append if messages is not None else None
    with patch.object(wl.api_enrollment, "begin", return_value=_grant()), \
         patch.object(wl.api_enrollment, "finish") as finish, \
         patch.object(wl.enrollment, "write_token_file", return_value="/tmp/x.token"), \
         patch.object(wl.enrollment, "remove_token_file") as remove, \
         patch.object(wl, "download_package", return_value="/tmp/wazuh-agent.deb"), \
         patch.object(wl, "_get_os_info", return_value=os_type), \
         patch.object(wl, "run_privileged_command", side_effect=fake_run), \
         patch.object(wl.settings, "set") as set_:
        ok = wl.full_install(cb)
    return ok, captured.get("script", ""), finish, remove, set_


@pytest.mark.unit
class TestLinuxFullInstall:
    def test_request_failure_aborts_before_privileged_step(self):
        messages = []
        with patch.object(wl, "download_package", return_value="/tmp/p.deb"), \
             patch.object(wl, "_get_os_info", return_value="deb"), \
             patch.object(wl.api_enrollment, "begin",
                          side_effect=EnrollmentError("auth_expired", 401)), \
             patch.object(wl, "run_privileged_command") as run:
            assert wl.full_install(messages.append) is False
        run.assert_not_called()
        assert any("auth_expired" in m for m in messages)

    def test_no_request_when_download_fails(self):
        with patch.object(wl, "download_package", return_value=None), \
             patch.object(wl.api_enrollment, "begin") as begin:
            assert wl.full_install() is False
        begin.assert_not_called()

    def test_uses_returned_agent_name_and_groups(self):
        ok, script, finish, remove, set_ = _run_install()
        assert ok is True
        assert ("WAZUH_AGENT_NAME='host-AB12-3fa91c07de' "
                "WAZUH_AGENT_GROUP='default,u.x' dpkg -i") in script
        for legacy in ("WAZUH_MANAGER", "WAZUH_REGISTRATION", "WAZUH_PROTOCOL",
                       "bin/agent-auth'", "<address>", "WAZUH_ENROLLMENT_TOKEN", "SECRET-TOKEN-VALUE"):
            assert legacy not in script
        assert "wazuh-agent-auth' --token-file" in script
        remove.assert_called_once_with("/tmp/x.token")
        finish.assert_called_once()
        assert finish.call_args.args[1] is True
        set_.assert_any_call("wazuh", "agent_name", "host-AB12-3fa91c07de")

    def test_agent_started_only_after_enrollment(self):
        _, script, *_ = _run_install()
        guard = script.index('if [ "$RS_ENROLLED" -ne 1 ]; then exit 0; fi')
        assert script.index("--token-file") < guard < script.index("systemctl restart wazuh-agent")

    def test_enrollment_failure_confirms_failed(self):
        messages = []
        ok, _, finish, *_ = _run_install(
            output="ENROLL_RESULT=failed REASON=token_rejected NAME=h GROUPS=default",
            messages=messages)
        assert ok is False
        assert any("token_rejected" in m for m in messages)
        assert finish.call_args.args[1:] == (False, "token_rejected")

    def test_unsupported_distro_makes_no_request(self):
        with patch.object(wl, "download_package", return_value="/tmp/p"), \
             patch.object(wl, "_get_os_info", return_value=None), \
             patch.object(wl.api_enrollment, "begin") as begin, \
             patch.object(wl, "run_privileged_command") as run:
            assert wl.full_install() is False
        begin.assert_not_called()
        run.assert_not_called()

    def test_group_name_sanitized(self):
        with patch.object(wl.settings, "get", return_value="a'b;c@example.com"):
            assert wl.get_agent_group() == "abc.example.com"

    def test_agent_name_prefers_enrolled_name(self):
        with patch.object(wl.settings, "get", return_value="srv-name-01"):
            assert wl.get_agent_name() == "srv-name-01"


@pytest.mark.unit
class TestLinuxReenroll:
    def test_force_enroll_with_new_grant(self):
        captured = {}

        def fake_run(cmd, timeout=120):
            captured["script"] = cmd[-1]
            return True, "ENROLL_RESULT=enrolled NAME=host-AB12-3fa91c07de GROUPS=default,u.x"

        with patch.object(wl, "is_agent_installed", return_value=True), \
             patch.object(wl.api_enrollment, "begin", return_value=_grant()), \
             patch.object(wl.api_enrollment, "finish") as finish, \
             patch.object(wl.enrollment, "write_token_file", return_value="/tmp/x.token"), \
             patch.object(wl.enrollment, "remove_token_file"), \
             patch.object(wl, "run_privileged_command", side_effect=fake_run), \
             patch.object(wl.settings, "set"):
            ok, msg = wl.reenroll_agent()
        assert ok is True
        assert "--force-enroll --token-file" in captured["script"]
        assert "RS_NAME='host-AB12-3fa91c07de'" in captured["script"]
        assert finish.call_args.args[1] is True

    def test_request_failure_reported(self):
        with patch.object(wl, "is_agent_installed", return_value=True), \
             patch.object(wl.api_enrollment, "begin",
                          side_effect=EnrollmentError("rate_limited", 429)):
            assert wl.reenroll_agent() == (False, "rate_limited")
