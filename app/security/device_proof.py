"""Pillar 26 — a token works only on the phone it was issued to.

The app keeps an EC P-256 key in the Android Keystore; its private half cannot leave the
phone. Signing in sends the certificates of the key (security/attestation.py) and ties both
tokens to it: they carry its SHA-256 thumbprint in the `cnf` claim. From then on every
request is signed with it:

    X-Device-Key     : base64 public key (SPKI)
    X-App-Timestamp  : unix seconds, X-App-Nonce : random, single-use (shared with Pillar 13)
    X-Device-Proof   : base64 ECDSA-SHA256("METHOD\\npath?query\\nts\\nnonce")

A copied token comes without the right signature, whatever address or device id its
request shows. Only then is it called stolen (fraud.token_stolen). A new IP address alone
means nothing: a phone changes it on every step from Wi-Fi to mobile data.

Tokens of the web portal have no `cnf` and are not checked here.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import time
from typing import Optional

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_der_public_key
from fastapi import HTTPException, status
from starlette.requests import HTTPConnection

from app.security import attestation

WINDOW_SEC = 300
RETRY_HEADER = "X-Proof-Retry"          # "sign again": the app then takes the time from `Date`
_seen: dict[str, float] = {}


def _load(encoded: str) -> tuple[ec.EllipticCurvePublicKey, str]:
    der = base64.b64decode(encoded, validate=True)
    key = load_der_public_key(der)
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("not a P-256 key")
    return key, hashlib.sha256(der).hexdigest()


def key_of(chain: Optional[list[str]]) -> Optional[str]:
    """Thumbprint for the `cnf` claim, from the certificates of the key sent at sign-in."""
    if not chain:
        return None
    try:
        return _load(base64.b64encode(attestation.load_leaf(chain)).decode())[1]
    except (ValueError, UnsupportedAlgorithm):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Qurilma kaliti noto'g'ri")


def message(method: str, target: str, ts: str, nonce: str) -> bytes:
    return f"{method}\n{target}\n{ts}\n{nonce}".encode()


def _target(conn: HTTPConnection) -> str:
    path = conn.scope.get("raw_path") or conn.scope["path"].encode()
    query = conn.scope.get("query_string", b"")
    return (path + (b"?" + query if query else b"")).decode("latin-1")


def is_owner(conn: HTTPConnection, claims: dict) -> bool:
    """False when the token was tied to another phone's key. Raises 403 with RETRY_HEADER
    when the key is right but the request is old or was seen before."""
    bound_to = claims.get("cnf")
    if bound_to is None:
        return True
    h = conn.headers
    ts, nonce = h.get("x-app-timestamp", ""), h.get("x-app-nonce", "")
    try:
        key, thumbprint = _load(h.get("x-device-key", ""))
        if thumbprint != bound_to:
            return False
        method = conn.scope.get("method", "GET")            # a WebSocket handshake is a GET
        key.verify(base64.b64decode(h.get("x-device-proof", ""), validate=True),
                   message(method, _target(conn), ts, nonce), ec.ECDSA(hashes.SHA256()))
    except (ValueError, binascii.Error, InvalidSignature):
        return False

    now = time.time()
    if not ts.isdigit() or abs(now - int(ts)) > WINDOW_SEC:
        raise _again("Telefon vaqti noto'g'ri. Sana va vaqtni tekshiring")
    for old in [n for n, at in list(_seen.items()) if now - at > 2 * WINDOW_SEC]:
        _seen.pop(old, None)
    if _seen.setdefault(f"{thumbprint}:{nonce}", now) != now:
        raise _again("So'rov takrorlandi")
    return True


def _again(reason: str) -> HTTPException:
    return HTTPException(status.HTTP_403_FORBIDDEN, reason, headers={RETRY_HEADER: "1"})
