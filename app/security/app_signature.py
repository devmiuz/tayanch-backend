"""Pillar 13 — HMAC request signing (block Postman/curl/automated scripts).

Only the genuine app knows the shared HMAC secret (in the real APK it lives in
an NDK .so and is unwrapped through the hardware Keystore — Pillar 8/17). Each
request carries:

    X-App-Timestamp : unix seconds (replay window ±300s)
    X-App-Nonce     : random, single-use within the window
    X-App-Signature : hex( HMAC-SHA256(secret, "METHOD\\npath\\nts\\nnonce") )

A request that lacks a valid, fresh, unique signature is rejected — so a stolen
URL replayed from Postman fails even with a leaked bearer token.

Disabled by default (REQUIRE_APP_SIGNATURE=false) so the current Android build,
which has not added the header yet, keeps working. The verification logic is
fully implemented and flips on with one env var for the security demo.
"""
from __future__ import annotations

import hashlib
import hmac
import time

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from app.config import settings
from app.security.device_proof import RETRY_HEADER

_WINDOW_SEC = 300
# Endpoints reachable before the app can sign (and the docs/health probes).
_EXEMPT_PREFIXES = ("/docs", "/openapi.json", "/redoc", "/health", "/api/v1/interviewer", "/api/v1/admin",
                    "/api/v1/account-deletion")
_seen_nonces: dict[str, float] = {}


def expected_signature(method: str, path: str, ts: str, nonce: str) -> str:
    msg = f"{method}\n{path}\n{ts}\n{nonce}".encode()
    return hmac.new(settings.app_hmac_secret.encode(), msg, hashlib.sha256).hexdigest()


class AppSignatureMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        # CORS preflight carries no signature; let the browser through.
        if request.method == "OPTIONS":
            return await call_next(request)
        if not settings.require_app_signature or request.url.path.startswith(_EXEMPT_PREFIXES):
            return await call_next(request)

        ts = request.headers.get("x-app-timestamp", "")
        nonce = request.headers.get("x-app-nonce", "")
        sig = request.headers.get("x-app-signature", "")
        now = time.time()

        if not (ts and nonce and sig):
            return self._deny("So'rov imzosi yo'q")
        try:
            if abs(now - float(ts)) > _WINDOW_SEC:
                return self._deny("So'rov vaqti eskirgan", again=True)
        except ValueError:
            return self._deny("Noto'g'ri timestamp")

        # Replay defense: a nonce may be used once inside the window.
        for k, seen_at in list(_seen_nonces.items()):
            if now - seen_at > _WINDOW_SEC:
                _seen_nonces.pop(k, None)
        if nonce in _seen_nonces:
            return self._deny("Nonce qayta ishlatildi", again=True)

        want = expected_signature(request.method, request.url.path, ts, nonce)
        if not hmac.compare_digest(want, sig):  # constant-time compare
            return self._deny("Imzo noto'g'ri")

        _seen_nonces[nonce] = now
        return await call_next(request)

    @staticmethod
    def _deny(reason: str, again: bool = False) -> JSONResponse:
        return JSONResponse({"status": "FORBIDDEN", "message": reason}, status_code=403,
                            headers={RETRY_HEADER: "1"} if again else None)
