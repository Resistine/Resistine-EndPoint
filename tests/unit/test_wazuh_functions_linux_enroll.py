"""
Unit tests for the Wazuh 5.0 install/enroll path in
plugins/wazuh/agent/wazuh_functions_linux.py. Privileged calls are mocked;
the generated script is inspected, not run.
"""
from unittest.mock import patch

import pytest

wl = pytest.importorskip("plugins.wazuh.agent.wazuh_functions_linux")


def _capture_install(os_type="deb", output="ENROLL_RESULT=enrolled NAME=h GROUPS=default,u.x"):
    captured = {}

    def fake_run(cmd, timeout=120):
        captured["script"] = cmd[-1]
        return True, output

    with patch.object(wl.enrollment, "has_enrollment_token", return_value=True), \
         patch.object(wl.enrollment, "write_token_file", return_value="/tmp/x.token"), \
         patch.object(wl.enrollment, "remove_token_file") as remove, \
         patch.object(wl, "download_package", return_value="/tmp/wazuh-agent.deb"), \
         patch.object(wl, "_get_os_info", return_value=os_type), \
         patch.object(wl, "get_agent_name", return_value="host-AB12"), \
         patch.object(wl, "get_agent_group", return_value="u.x"), \
         patch.object(wl, "run_privileged_command", side_effect=fake_run), \
         patch.object(wl.settings, "set"):
        ok = wl.full_install()
    return ok, captured.get("script", ""), remove


@pytest.mark.unit
class TestLinuxFullInstall:
    def test_aborts_without_token(self):
        with patch.object(wl.enrollment, "has_enrollment_token", return_value=False), \
             patch.object(wl, "download_package") as download, \
             patch.object(wl, "run_privileged_command") as run:
            assert wl.full_install() is False
        download.assert_not_called()
        run.assert_not_called()

    def test_deb_install_uses_5x_variables_only(self):
        ok, script, remove = _capture_install()
        assert ok is True
        assert "WAZUH_AGENT_NAME='host-AB12' WAZUH_AGENT_GROUP='default,u.x' dpkg -i" in script
        for legacy in ("WAZUH_MANAGER", "WAZUH_REGISTRATION", "WAZUH_PROTOCOL",
                       "bin/agent-auth'", "<address>", "WAZUH_ENROLLMENT_TOKEN"):
            assert legacy not in script
        assert "wazuh-agent-auth' --token-file" in script
        remove.assert_called_once_with("/tmp/x.token")

    def test_agent_started_only_after_enrollment(self):
        _, script, _ = _capture_install()
        guard = script.index('if [ "$RS_ENROLLED" -ne 1 ]; then exit 0; fi')
        assert script.index("--token-file") < guard < script.index("systemctl restart wazuh-agent")

    def test_enrollment_failure_reported(self):
        messages = []
        with patch.object(wl.enrollment, "has_enrollment_token", return_value=True), \
             patch.object(wl.enrollment, "write_token_file", return_value="/tmp/x.token"), \
             patch.object(wl, "download_package", return_value="/tmp/p.deb"), \
             patch.object(wl, "_get_os_info", return_value="deb"), \
             patch.object(wl, "get_agent_name", return_value="h"), \
             patch.object(wl, "get_agent_group", return_value="default"), \
             patch.object(wl, "run_privileged_command", return_value=(
                 True, "ENROLL_RESULT=failed REASON=token_rejected NAME=h GROUPS=default")):
            assert wl.full_install(messages.append) is False
        assert any("token_rejected" in m for m in messages)

    def test_unsupported_distro(self):
        with patch.object(wl.enrollment, "has_enrollment_token", return_value=True), \
             patch.object(wl, "download_package", return_value="/tmp/p"), \
             patch.object(wl, "_get_os_info", return_value=None), \
             patch.object(wl, "run_privileged_command") as run:
            assert wl.full_install() is False
        run.assert_not_called()

    def test_group_name_sanitized(self):
        with patch.object(wl.settings, "get", return_value="a'b;c@example.com"):
            assert wl.get_agent_group() == "abc.example.com"
