"""Delivery of one-time codes (Pillar 24): registration and password reset.

Two providers, chosen by TAYANCH_CODE_PROVIDER:

  console (default) — development: the code is written to the server log only.
  telegram          — Telegram Gateway (core.telegram.org/gateway). The code arrives in the
                      official "Verification Codes" chat of the Telegram account that
                      belongs to the number. Codes to the number the Gateway account was
                      opened with are free; others are paid from its balance.

The Gateway can also create and check codes itself. That is not used: the code is ours,
so the limits, the expiry and the HMAC storage of security/otp.py stay in force.
"""
from __future__ import annotations

import json
import logging
import urllib.request

from app.config import settings

log = logging.getLogger("tayanch.codes")

_GATEWAY = "https://gatewayapi.telegram.org/sendVerificationMessage"


def _send_telegram(phone: str, code: str) -> None:
    body = {
        "phone_number": "+" + "".join(c for c in phone if c.isdigit()),      # E.164
        "code": code,
        # Telegram marks the code as expired when we stop accepting it, and gives the
        # money back if it was not delivered by then. It takes 30 to 3600 seconds.
        "ttl": min(max(settings.otp_ttl_min * 60, 30), 3600),
    }
    req = urllib.request.Request(_GATEWAY, data=json.dumps(body).encode(), method="POST", headers={
        "Authorization": f"Bearer {settings.telegram_gateway_token}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        answer = json.loads(resp.read().decode() or "{}")
    if not answer.get("ok"):
        raise RuntimeError(f"Telegram Gateway: {answer.get('error', 'unknown error')}")


def send_code(phone: str, code: str) -> None:
    """Runs after the response is sent. A failure is only logged: an answer that depends
    on the delivery would tell strangers which numbers are registered."""
    try:
        if settings.code_provider == "telegram":
            _send_telegram(phone, code)
        else:
            log.warning("[DEV CODE] to %s: %s", phone, code)
    except Exception:  # noqa: BLE001
        log.exception("The code was not delivered")
