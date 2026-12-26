"""Telegram Gateway: what is sent, and that failures stay inside the server."""
import io
import json

import pytest

from app.config import settings
from app.services import code_sender


@pytest.fixture
def gateway(monkeypatch):
    calls, answer = [], {"ok": True, "result": {"request_id": "1"}}
    monkeypatch.setattr(settings, "code_provider", "telegram")
    monkeypatch.setattr(settings, "telegram_gateway_token", "token-for-tests")

    def urlopen(req, timeout):
        calls.append(req)
        return io.BytesIO(json.dumps(answer).encode())
    monkeypatch.setattr(code_sender.urllib.request, "urlopen", urlopen)
    return calls, answer


def test_our_own_code_goes_to_the_gateway(gateway):
    calls, _ = gateway
    code_sender.send_code("+998 90 123-45-67", "012345")
    assert calls[0].full_url == "https://gatewayapi.telegram.org/sendVerificationMessage"
    assert calls[0].get_header("Authorization") == "Bearer token-for-tests"
    assert json.loads(calls[0].data) == {"phone_number": "+998901234567", "code": "012345", "ttl": 300}


def test_a_refusal_is_logged_without_the_code(gateway, caplog):
    _, answer = gateway
    answer.clear()
    answer.update(ok=False, error="ACCESS_TOKEN_INVALID")
    code_sender.send_code("+998901234567", "012345")
    assert "ACCESS_TOKEN_INVALID" in caplog.text
    assert "012345" not in caplog.text and "token-for-tests" not in caplog.text


def test_an_undelivered_code_does_not_change_the_answer(gateway, client, monkeypatch):
    def down(req, timeout):
        raise OSError("no network")
    monkeypatch.setattr(code_sender.urllib.request, "urlopen", down)
    assert client.post("/api/v1/auth/register/code", json={"phone_number": "+998901112233"}).status_code == 200
