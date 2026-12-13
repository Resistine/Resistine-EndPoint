"""
Unit tests for plugins/wazuh/agent/api_enrollment.py — the client side of
installer-enrollment-contract.md (wazuh-api agent enrollment).

HTTP is mocked at api_enrollment._post; no network.
"""
import logging
from unittest.mock import MagicMock, patch

import pytest

from plugins.wazuh.agent import api_enrollment as ae
from plugins.wazuh.agent import enrollment

GOOD = {
    "request_id": "9f2c-req",
    "token": "SECRET-ENROLL-TOKEN",
    "agent_name": "DESKTOP-ABC-3fa91c07de",
    "groups": ["default", "user.host.com"],
    "expires_in": "1h",
}


def _resp(status, body=None):
    r = MagicMock()
    r.status_code = status
    if body is None:
        r.json.side_effect = ValueError("no json")
    else:
        r.json.return_value = body
    return r


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Signed in, config dir in tmp, no sleeping."""
    monkeypatch.delenv(ae.API_BASE_ENV_VAR, raising=False)
    with patch.object(enrollment.settings, "get_config_dir", return_value=str(tmp_path)), \
         patch.object(ae, "get_access_token", return_value="ACCESS-TOKEN"), \
         patch.object(ae.time, "sleep"):
        ae.set_last_failure("")
        yield tmp_path


def _post_seq(*responses):
    return patch.object(ae, "_post", side_effect=list(responses))


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
@pytest.mark.unit
class TestDeviceName:
    @pytest.mark.parametrize("raw,expected", [
        ("DESKTOP-ABC", "DESKTOP-ABC"),
        ("Jane's MacBook Pro.local", "Jane-s-MacBook-Pro.local"),
        ("--weird", "weird"),
        ("___", "device"),
        ("a" * 150, "a" * 100),
    ])
    def test_contract_format(self, raw, expected):
        assert ae.device_name(raw) == expected

    def test_defaults_to_hostname(self):
        with patch.object(ae.socket, "gethostname", return_value="My PC"):
            assert ae.device_name() == "My-PC"


@pytest.mark.unit
class TestApiBase:
    def test_default(self, monkeypatch):
        monkeypatch.delenv(ae.API_BASE_ENV_VAR, raising=False)
        with patch.object(ae.settings, "get", return_value=""):
            assert ae.get_api_base() == ae.WAZUH_API_BASE.rstrip("/")

    def test_setting_overrides_default(self, monkeypatch):
        monkeypatch.delenv(ae.API_BASE_ENV_VAR, raising=False)
        with patch.object(ae.settings, "get", return_value="http://10.23.128.5:8899/"):
            assert ae.get_api_base() == "http://10.23.128.5:8899"

    def test_env_overrides_setting(self, monkeypatch):
        monkeypatch.setenv(ae.API_BASE_ENV_VAR, "https://alexa.resisti.net:8002")
        with patch.object(ae.settings, "get", return_value="http://x:1"):
            assert ae.get_api_base() == "https://alexa.resisti.net:8002"


@pytest.mark.unit
class TestAccessToken:
    def test_save_encrypted_in_auth_namespace(self):
        with patch.object(ae.settings, "set_secret", return_value=True) as s:
            assert ae.save_access_token("  tok ") is True
        s.assert_called_once_with("auth", "access_token", "tok")

    def test_save_rejects_empty(self):
        with patch.object(ae.settings, "set_secret") as s:
            assert ae.save_access_token("") is False
        s.assert_not_called()


# ---------------------------------------------------------------------------
# Request
# ---------------------------------------------------------------------------
@pytest.mark.unit
class TestRequestEnrollment:
    def test_success(self, env):
        with _post_seq(_resp(200, GOOD)) as post:
            grant = ae.request_enrollment()
        assert grant.request_id == "9f2c-req"
        assert grant.agent_name == "DESKTOP-ABC-3fa91c07de"
        assert grant.groups_csv == "default,user.host.com"
        path, token, body = post.call_args[0]
        assert path == ae.REQUEST_PATH
        assert token == "ACCESS-TOKEN"
        assert set(body) == {"device_name"}

    def test_not_signed_in_makes_no_request(self, env):
        with patch.object(ae, "get_access_token", return_value=None), \
             patch.object(ae, "_post") as post:
            with pytest.raises(ae.EnrollmentError) as e:
                ae.request_enrollment()
        assert e.value.reason == ae.REASON_NOT_SIGNED_IN
        post.assert_not_called()

    @pytest.mark.parametrize("status,reason", [
        (401, ae.REASON_AUTH_EXPIRED),
        (403, ae.REASON_UNAVAILABLE),
        (404, ae.REASON_UNAVAILABLE),
        (422, ae.REASON_INVALID),
        (429, ae.REASON_RATE_LIMITED),
        (500, ae.REASON_SERVER),
    ])
    def test_error_table_no_retry(self, env, status, reason):
        with _post_seq(_resp(status, {"detail": "x"})) as post:
            with pytest.raises(ae.EnrollmentError) as e:
                ae.request_enrollment()
        assert e.value.reason == reason
        assert post.call_count == 1

    def test_503_retries_three_times_after_30s(self, env):
        with _post_seq(_resp(503, {}), _resp(503, {}), _resp(503, {}), _resp(200, GOOD)) as post:
            grant = ae.request_enrollment()
        assert grant.request_id == "9f2c-req"
        assert post.call_count == 4
        assert [c.args[0] for c in ae.time.sleep.call_args_list] == [30, 30, 30]

    def test_503_gives_up_after_retries(self, env):
        with _post_seq(*[_resp(503, {})] * 4) as post:
            with pytest.raises(ae.EnrollmentError) as e:
                ae.request_enrollment()
        assert e.value.reason == ae.REASON_SERVER
        assert post.call_count == 4

    def test_network_error(self, env):
        import requests
        with patch.object(ae, "_post", side_effect=requests.ConnectionError("boom")):
            with pytest.raises(ae.EnrollmentError) as e:
                ae.request_enrollment()
        assert e.value.reason == ae.REASON_UNREACHABLE

    def test_unusable_answer_is_revoked(self, env):
        bad = dict(GOOD, agent_name="bad name; rm -rf")
        with _post_seq(_resp(200, bad), _resp(200, {"revoked": True})) as post:
            with pytest.raises(ae.EnrollmentError) as e:
                ae.request_enrollment()
        assert e.value.reason == ae.REASON_BAD_RESPONSE
        path, _, body = post.call_args_list[1].args
        assert path == ae.CONFIRM_PATH
        assert body == {"request_id": "9f2c-req", "status": "failed"}

    def test_missing_fields(self, env):
        with _post_seq(_resp(200, {"token": "x"})):
            with pytest.raises(ae.EnrollmentError) as e:
                ae.request_enrollment()
        assert e.value.reason == ae.REASON_BAD_RESPONSE

    def test_tokens_never_logged(self, env, caplog):
        from utils.logger import logger as app_logger
        handler_id = app_logger.add(lambda m: caplog.handler.emit(
            logging.makeLogRecord({"msg": str(m), "levelno": 20})), level="DEBUG")
        try:
            with _post_seq(_resp(200, GOOD)):
                grant = ae.request_enrollment()
        finally:
            app_logger.remove(handler_id)
        text = caplog.text + repr(grant)
        assert "SECRET-ENROLL-TOKEN" not in text
        assert "ACCESS-TOKEN" not in text
        assert "9f2c-req" in caplog.text  # request ID is fine to log


# ---------------------------------------------------------------------------
# begin / finish
# ---------------------------------------------------------------------------
@pytest.mark.unit
class TestBeginFinish:
    def test_begin_writes_local_token_file(self, env):
        with _post_seq(_resp(200, GOOD)):
            grant = ae.begin()
        assert enrollment.get_enrollment_token() == "SECRET-ENROLL-TOKEN"
        assert grant.token_file.endswith(enrollment.TOKEN_FILE_NAME)

    def test_begin_records_failure(self, env):
        with _post_seq(_resp(429, {})):
            with pytest.raises(ae.EnrollmentError):
                ae.begin()
        assert ae.last_failure_reason() == ae.REASON_RATE_LIMITED

    def test_finish_failed_revokes_and_deletes_file(self, env):
        with _post_seq(_resp(200, GOOD), _resp(200, {"revoked": True})) as post:
            grant = ae.begin()
            out = ae.finish(grant, ok=False, reason="token_rejected")
        assert out == {"revoked": True}
        assert enrollment.get_enrollment_token() is None
        assert post.call_args.args[2] == {"request_id": "9f2c-req", "status": "failed"}
        assert ae.last_failure_reason() == "token_rejected"
        assert post.call_count == 2  # failed is sent once

    def test_finish_ok_polls_404_until_enrolled(self, env):
        answers = [_resp(404, {"detail": "Agent has not enrolled yet"})] * 3 + [
            _resp(200, {"agent_id": "007", "groups": GOOD["groups"], "corrected": False})]
        with _post_seq(_resp(200, GOOD), *answers) as post:
            grant = ae.begin()
            out = ae.finish(grant, ok=True)
        assert out["agent_id"] == "007"
        assert post.call_count == 1 + 4
        assert post.call_args.args[2] == {"request_id": "9f2c-req", "status": "ok"}
        assert [c.args[0] for c in ae.time.sleep.call_args_list] == [5, 5, 5]

    def test_finish_ok_gives_up_after_12(self, env):
        with _post_seq(_resp(200, GOOD), *[_resp(404, {})] * 12) as post:
            grant = ae.begin()
            assert ae.finish(grant, ok=True) is None
        assert post.call_count == 1 + 12

    def test_finish_never_raises_on_network_error(self, env):
        import requests
        with _post_seq(_resp(200, GOOD)):
            grant = ae.begin()
        with patch.object(ae, "_post", side_effect=requests.ConnectionError()):
            assert ae.finish(grant, ok=False) is None
        assert enrollment.get_enrollment_token() is None

    def test_finish_without_grant_only_deletes_file(self, env):
        enrollment.write_local_token_file("leftover")
        with patch.object(ae, "_post") as post:
            assert ae.finish(None, ok=False) is None
        post.assert_not_called()
        assert enrollment.get_enrollment_token() is None


@pytest.mark.unit
def test_https_verifies_with_resistine_ca(monkeypatch):
    monkeypatch.setenv(ae.API_BASE_ENV_VAR, "https://dashboard.resisti.net:8002")
    with patch("utils.tls.resistine_ca_verify", return_value="/ca.pem"):
        assert ae._verify() == "/ca.pem"
    monkeypatch.setenv(ae.API_BASE_ENV_VAR, "http://10.23.128.5:8899")
    assert ae._verify() is True


@pytest.mark.unit
class TestLoginStoresAccessToken:
    def _method(self):
        login_main = pytest.importorskip("plugins.login.main")
        cls = next(c for c in vars(login_main).values()
                   if isinstance(c, type) and hasattr(c, "_save_access_token"))
        return cls._save_access_token

    def test_saves_token_from_verify_otp(self):
        with patch.object(ae, "save_access_token", return_value=True) as save:
            self._method()(None, {"status": "success", "token": "abc", "vpn_config": "x"})
        save.assert_called_once_with("abc")

    def test_missing_token_is_not_saved(self):
        with patch.object(ae, "save_access_token") as save:
            self._method()(None, {"status": "success"})
        save.assert_not_called()
