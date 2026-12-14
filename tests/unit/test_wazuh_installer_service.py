"""
Unit tests for plugins/wazuh/agent/installer_service.py.

Focused on the failure-reason flow added to handle the postinstall script's
new enrollment-step errors (duplicate_name, manager_unreachable, enroll_rc_*).
Before this branch the script always proceeded to launchctl bootstrap even
when enrollment failed, producing a misleading "launchctl bootstrap failed"
error in the UI. The new contract: the script aborts at the enrollment step
with a specific error string, and installer_service surfaces it as the
failure_reason — which the UI maps to a useful message.
"""
import json
import os
import sys

import pytest
from unittest.mock import patch

# Skip Windows-only side-effects when importing the wazuh package on CI.
sys.modules.setdefault("AppKit", __import__("types").ModuleType("AppKit"))


@pytest.fixture(autouse=True)
def patch_settings(isolated_settings, monkeypatch):
    """Use isolated settings — both for installer_service AND the darwin module
    it imports inside its functions."""
    monkeypatch.setattr(
        "plugins.wazuh.agent.installer_service.settings", isolated_settings
    )


def _write_status(tmp_path, payload):
    p = tmp_path / "install.status"
    p.write_text(json.dumps(payload))
    return str(p)


@pytest.mark.unit
class TestPollMapsEnrollmentFailures:
    """Each failure string from the postinstall script should land in
    failure_reason exactly as the UI's _REASON_MSG dict expects."""

    @pytest.mark.parametrize("script_error", [
        "duplicate_name",
        "manager_unreachable",
        "enroll_failed",
        "enroll_rc_127",
    ])
    def test_enrollment_error_surfaces_as_failure_reason(
        self, tmp_path, isolated_settings, script_error
    ):
        from plugins.wazuh.agent import installer_service as svc

        # Simulate the postinstall script's failed-at-enrollment status file.
        status_file = _write_status(tmp_path, {
            "status": "failed",
            "step": "enrollment",
            "error": script_error,
            "attempted_name": "MacBook-AABB-1",
        })
        isolated_settings.set("wazuh", "install_status_file", status_file)
        isolated_settings.set("wazuh", "install_state", svc.STATE_INSTALLING)

        result = svc.poll_install_progress()

        assert result["finished"] is True
        assert result["success"] is False
        assert result["step"] == "enrollment"
        assert result["error"] == script_error
        # Reason is what main.py reads to choose the UI message.
        assert isolated_settings.get("wazuh", "failure_reason", "") == script_error
        assert isolated_settings.get("wazuh", "install_state", "") == (
            svc.STATE_INSTALL_FAILED
        )

    def test_launchd_failure_still_surfaces_distinctly(
        self, tmp_path, isolated_settings
    ):
        """The launchctl bootstrap branch must keep its own reason — it
        means agent-auth succeeded but the daemon couldn't load."""
        from plugins.wazuh.agent import installer_service as svc

        status_file = _write_status(tmp_path, {
            "status": "failed",
            "step": "launchd",
            "error": "launchctl bootstrap failed",
            "detail": "5: Input/output error",
        })
        isolated_settings.set("wazuh", "install_status_file", status_file)
        isolated_settings.set("wazuh", "install_state", svc.STATE_INSTALLING)

        result = svc.poll_install_progress()

        assert result["success"] is False
        assert result["step"] == "launchd"
        assert isolated_settings.get("wazuh", "failure_reason", "") == (
            "launchctl bootstrap failed"
        )


@pytest.mark.unit
class TestPollSuccessFlow:
    """Success path: enrolled or restored → STATE_READY; otherwise STATE_INSTALLED.
    The script now includes agent_name in the success payload so we can
    eventually show the suffix-promoted name in the UI."""

    @pytest.mark.parametrize("enrollment,expected_state", [
        ("enrolled", "ready"),
        ("restored", "ready"),
        ("none", "installed"),  # legacy no-enrollment path
    ])
    def test_success_transitions_to_correct_state(
        self, tmp_path, isolated_settings, enrollment, expected_state
    ):
        from plugins.wazuh.agent import installer_service as svc

        status_file = _write_status(tmp_path, {
            "status": "success",
            "step": "done",
            "enrollment": enrollment,
            "agent_name": "MacBook-AABB-1750000000-2",
        })
        isolated_settings.set("wazuh", "install_status_file", status_file)
        isolated_settings.set("wazuh", "install_state", svc.STATE_INSTALLING)
        isolated_settings.set("auth", "email", "user@example.com")

        result = svc.poll_install_progress()

        assert result["finished"] is True
        assert result["success"] is True
        assert result["enrollment"] == enrollment
        state = isolated_settings.get("wazuh", "install_state", "")
        assert state == expected_state


@pytest.mark.unit
class TestUIReasonMessages:
    """The UI must have a friendly message for every reason the script now
    emits — otherwise users see raw strings like 'duplicate_name'."""

    @pytest.mark.parametrize("reason", [
        "user_canceled",
        "script_failed",
        "pkg_corrupted",
        "no_status_file",
        "duplicate_name",
        "manager_unreachable",
        "enroll_failed",
    ])
    def test_every_known_reason_has_message(self, reason):
        # Pull the _REASON_MSG dict by importing the source — module-load
        # of plugins.wazuh.main triggers customtkinter which isn't safe in
        # CI, so we parse the source text instead.
        src = os.path.join(
            os.path.dirname(__file__), "..", "..", "plugins", "wazuh", "main.py"
        )
        with open(src) as f:
            content = f.read()
        # Trivial sanity: the friendly message must reference each reason key.
        assert f'"{reason}":' in content, (
            f"main.py is missing a UI message for reason {reason!r}"
        )

    def test_enroll_rc_pattern_has_generic_handler(self):
        src = os.path.join(
            os.path.dirname(__file__), "..", "..", "plugins", "wazuh", "main.py"
        )
        with open(src) as f:
            content = f.read()
        assert 'reason.startswith("enroll_rc_")' in content, (
            "main.py must catch enroll_rc_<N> reasons emitted by the script"
        )


# ===========================================================================
# wazuh-api enrollment (installer-enrollment-contract.md)
# ===========================================================================
@pytest.mark.unit
class TestTriggerInstallWithGrant:
    def _grant(self):
        from plugins.wazuh.agent.api_enrollment import Grant
        return Grant(request_id="req-7", agent_name="MacBook-AABB-3fa91c07de",
                     groups=["default", "user.example.com"], token="T")

    def _downloaded(self, tmp_path, isolated_settings):
        from plugins.wazuh.agent import installer_service as svc
        pkg = tmp_path / "wazuh.pkg"
        pkg.write_bytes(b"pkg")
        isolated_settings.set("wazuh", "install_state", svc.STATE_DOWNLOADED)
        isolated_settings.set("wazuh", "pkg_cached_path", str(pkg))
        return str(pkg)

    def test_launches_with_returned_name_and_groups(self, tmp_path, isolated_settings):
        from plugins.wazuh.agent import installer_service as svc
        pkg = self._downloaded(tmp_path, isolated_settings)
        with patch.object(svc.api_enrollment, "begin", return_value=self._grant()), \
             patch.object(svc.enrollment_tokens, "write_token_file", return_value="/tmp/t"), \
             patch("plugins.wazuh.agent.wazuh_functions_darwin.write_env_file",
                   return_value=True) as env, \
             patch("plugins.wazuh.agent.wazuh_functions_darwin._launch_postinstall",
                   return_value=(True, "/tmp/status")) as launch:
            assert svc.trigger_install(None) is True
        env.assert_called_once_with("MacBook-AABB-3fa91c07de", "default,user.example.com")
        args, kwargs = launch.call_args
        assert args[:3] == (pkg, "MacBook-AABB-3fa91c07de", "default,user.example.com")
        assert kwargs["token_file"] == "/tmp/t"
        assert isolated_settings.get("wazuh", "enroll_request_id", "") == "req-7"

    def test_request_failure_fails_before_admin_prompt(self, tmp_path, isolated_settings):
        from plugins.wazuh.agent import installer_service as svc
        from plugins.wazuh.agent.api_enrollment import EnrollmentError
        self._downloaded(tmp_path, isolated_settings)
        with patch.object(svc.api_enrollment, "begin",
                          side_effect=EnrollmentError("auth_expired", 401)), \
             patch("plugins.wazuh.agent.wazuh_functions_darwin._launch_postinstall") as launch:
            assert svc.trigger_install(None) is False
        launch.assert_not_called()
        assert svc.get_failure_reason() == "auth_expired"

    def test_user_cancel_confirms_failed(self, tmp_path, isolated_settings):
        from plugins.wazuh.agent import installer_service as svc
        self._downloaded(tmp_path, isolated_settings)
        with patch.object(svc.api_enrollment, "begin", return_value=self._grant()), \
             patch.object(svc.api_enrollment, "finish_async") as confirm, \
             patch.object(svc.enrollment_tokens, "write_token_file", return_value="/tmp/t"), \
             patch.object(svc.enrollment_tokens, "remove_token_file"), \
             patch("plugins.wazuh.agent.wazuh_functions_darwin.write_env_file",
                   return_value=True), \
             patch("plugins.wazuh.agent.wazuh_functions_darwin._launch_postinstall",
                   return_value=(False, None)):
            assert svc.trigger_install(None) is False
        confirm.assert_called_once_with("req-7", False)
        assert svc.get_failure_reason() == "user_canceled"

    @pytest.mark.parametrize("status,ok", [("success", True), ("failed", False)])
    def test_poll_finish_sends_confirm_once(self, tmp_path, isolated_settings, status, ok):
        from plugins.wazuh.agent import installer_service as svc
        status_file = _write_status(tmp_path, {
            "status": status, "step": "done" if ok else "enrollment",
            "enrollment": "enrolled" if ok else "", "error": "" if ok else "token_rejected",
        })
        isolated_settings.set("wazuh", "install_status_file", status_file)
        isolated_settings.set("wazuh", "install_state", svc.STATE_INSTALLING)
        isolated_settings.set("wazuh", "enroll_request_id", "req-7")
        isolated_settings.set("wazuh", "enroll_agent_name", "MacBook-AABB-3fa91c07de")
        with patch.object(svc.api_enrollment, "finish_async") as confirm:
            svc.poll_install_progress()
        confirm.assert_called_once_with("req-7", ok)
        assert isolated_settings.get("wazuh", "enroll_request_id", "") == ""
        if ok:
            assert isolated_settings.get("wazuh", "agent_name", "") == "MacBook-AABB-3fa91c07de"
        else:
            assert svc.get_failure_reason() == "token_rejected"


@pytest.mark.unit
class TestWizardNoReenroll:
    @pytest.mark.parametrize("reason", [
        "token_rejected", "duplicate_name", "auth_expired", "not_signed_in",
        "rate_limited", "server_unavailable", "wazuh_api_unreachable",
        "enrollment_unavailable", "enrollment_invalid", "bad_response",
    ])
    def test_reasons_skip_reenroll_and_have_messages(self, reason):
        from plugins.login import setup_steps
        assert setup_steps._no_reenroll(reason) is True
        assert reason in setup_steps._WZ_REASON_KEYS
        assert f'"{reason}":' in open(os.path.join(
            os.path.dirname(__file__), "..", "..", "plugins", "wazuh", "main.py")).read()

    @pytest.mark.parametrize("reason", ["manager_unreachable", "enroll_rc_1", "", None])
    def test_other_reasons_still_reenroll(self, reason):
        from plugins.login import setup_steps
        assert setup_steps._no_reenroll(reason) is False

    def test_i18n_keys_exist(self):
        from plugins.login import setup_steps
        with open(os.path.join(os.path.dirname(__file__), "..", "..",
                               "utils", "i18n", "en.json"), encoding="utf-8") as f:
            strings = json.load(f)
        for key in setup_steps._WZ_REASON_KEYS.values():
            assert key in strings, key


@pytest.mark.unit
class TestReenrollFailureMessage:
    def test_known_reason_shown(self):
        from plugins.login import setup_steps
        setup_steps._reenroll_failure["reason"] = "rate_limited"
        msg = setup_steps._reenroll_fail_message("generic")
        assert msg != "generic"
        assert msg == setup_steps._wazuh_reason_message("rate_limited")

    def test_unknown_reason_keeps_default(self):
        from plugins.login import setup_steps
        setup_steps._reenroll_failure["reason"] = "Wazuh agent is not installed"
        assert setup_steps._reenroll_fail_message("generic") == "generic"
