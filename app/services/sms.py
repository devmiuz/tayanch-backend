"""SMS delivery for one-time codes (password reset).

Two providers, chosen by TAYANCH_SMS_PROVIDER:

  console (default) — development: the message is written to the server log
                      only. Nothing leaves the machine.
  eskiz             — production: Eskiz.uz SMS gateway (notify.eskiz.uz), the
                      common Uzbek provider. Credentials come from the
                      environment; the API token is fetched once and cached.

The code itself is never logged by the eskiz provider and never returned to the
client by the API.
"""
from __future__ import annotations

import json
import logging
import threading
import urllib.parse
import urllib.request
from typing import Optional

from app.config import settings

log = logging.getLogger("tayanch.sms")

_ESKIZ = "https://notify.eskiz.uz/api"
_token: Optional[str] = None
_lock = threading.Lock()


def _post_form(url: str, data: dict, token: Optional[str] = None) -> dict:
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(url, data=body, method="POST")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode() or "{}")


def _eskiz_token(refresh: bool = False) -> str:
    global _token
    with _lock:
        if _token is None or refresh:
            out = _post_form(f"{_ESKIZ}/auth/login",
                             {"email": settings.eskiz_email, "password": settings.eskiz_password})
            _token = out["data"]["token"]
        return _token


def _send_eskiz(phone: str, text: str) -> None:
    payload = {"mobile_phone": phone.lstrip("+"), "message": text, "from": settings.eskiz_from}
    try:
        _post_form(f"{_ESKIZ}/message/sms/send", payload, _eskiz_token())
    except urllib.error.HTTPError as exc:
        if exc.code != 401:
            raise
        _post_form(f"{_ESKIZ}/message/sms/send", payload, _eskiz_token(refresh=True))


def send_sms(phone: str, text: str) -> None:
    """Deliver `text` to `phone`. Errors are logged, never shown to the caller,
    so the API response cannot reveal whether a number is registered."""
    try:
        if settings.sms_provider == "eskiz":
            _send_eskiz(phone, text)
        else:
            log.warning("[DEV SMS] to %s: %s", phone, text)
    except Exception:  # noqa: BLE001 — delivery failure must not leak via the API
        log.exception("SMS delivery failed")
