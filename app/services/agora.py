"""Agora RTC token service for the 1-to-1 mock-interview video room.

Implements the real Agora AccessToken2 ("007") packing + HMAC-SHA256 signing.
If TAYANCH_AGORA_APP_ID / APP_CERTIFICATE are configured it issues production
tokens the Agora Web/Android SDK accepts; otherwise it returns a clearly
labelled DEV token so the negotiation lifecycle (server mints an ephemeral,
channel-scoped, expiring token; client joins with it) is fully demonstrable
without an Agora account.

Tokens are ephemeral and scoped to one channel + uid — a leaked token cannot be
replayed into another room or after it expires.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
import zlib

from app.config import settings

# The two legs of the call. Fixed uids: a token minted for one leg cannot join as the other.
INTERVIEWER_UID = 1001
CANDIDATE_UID = 2002

_VERSION = "007"
_RTC_SERVICE = 1
# RTC privileges
_JOIN_CHANNEL = 1
_PUBLISH_AUDIO = 2
_PUBLISH_VIDEO = 3
_PUBLISH_DATA = 4


def _u16(x: int) -> bytes:
    return struct.pack("<H", x)


def _u32(x: int) -> bytes:
    return struct.pack("<I", x)


def _pstr(b: bytes) -> bytes:
    return _u16(len(b)) + b


def _pack_privileges(privs: dict[int, int]) -> bytes:
    out = _u16(len(privs))
    for k in sorted(privs):
        out += _u16(k) + _u32(privs[k])
    return out


def _build_access_token2(channel: str, uid: int, ttl_sec: int) -> str:
    app_id = settings.agora_app_id
    app_cert = settings.agora_app_certificate
    issue_ts = int(time.time())
    expire = ttl_sec
    salt = secrets.randbelow(99_999_999) + 1

    # RTC service: join + publish privileges, scoped to this channel + uid.
    # Like `expire`, a privilege lifetime is in seconds from issue_ts, not a date.
    privs = {
        _JOIN_CHANNEL: ttl_sec,
        _PUBLISH_AUDIO: ttl_sec,
        _PUBLISH_VIDEO: ttl_sec,
        _PUBLISH_DATA: ttl_sec,
    }
    service = (
        _u16(_RTC_SERVICE)
        + _pack_privileges(privs)
        + _pstr(channel.encode())
        + _pstr(str(uid).encode() if uid else b"")
    )

    signing_info = (
        _pstr(app_id.encode())
        + _u32(issue_ts)
        + _u32(expire)
        + _u32(salt)
        + _u16(1)              # one service
        + service
    )

    # signing key = HMAC(salt, HMAC(issue_ts, app_cert))
    k1 = hmac.new(_u32(issue_ts), app_cert.encode(), hashlib.sha256).digest()
    signing_key = hmac.new(_u32(salt), k1, hashlib.sha256).digest()
    signature = hmac.new(signing_key, signing_info, hashlib.sha256).digest()

    payload = _pstr(signature) + signing_info
    return _VERSION + base64.b64encode(zlib.compress(payload)).decode()


def issue_rtc_token(channel: str, uid: int) -> dict:
    """Returns {token, app_id, channel, uid, expires_in, mode}."""
    ttl = settings.agora_token_ttl_sec
    if settings.agora_app_id and settings.agora_app_certificate:
        token = _build_access_token2(channel, uid, ttl)
        mode = "production"
    else:
        # No Agora account configured — labelled dev token, same shape/lifecycle.
        token = f"DEV-AGORA-TOKEN.{channel}.{uid}.{int(time.time()) + ttl}"
        mode = "dev"
    return {
        "token": token,
        "app_id": settings.agora_app_id or "DEV_APP_ID",
        "channel": channel,
        "uid": uid,
        "expires_in": ttl,
        "mode": mode,
    }
