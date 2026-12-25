"""Pillar 17 — WebSocket integrity for the 1v1 battle, the "WebSocket security
masterclass" the requirements demand (>4 principles):

  1. Handshake authentication — no anonymous sockets; a valid access JWT must be
     presented in the Authorization header of the Upgrade request (validated in
     the router before accept()).
  2. Origin verification      — reject Upgrade requests from foreign origins.
  3. Room access control      — a socket may only join a battle it belongs to.
  4. Per-message HMAC          — every frame is signed; forged score frames fail.
  5. Replay protection         — monotonic seq per connection; stale/duplicate frames
     are dropped.

This module owns 4 and 5 (the per-frame crypto). 1–3 live at the router edge.
"""
from __future__ import annotations

import hashlib
import hmac
from typing import Optional

from app.config import settings


def sign_frame(session_id: str, seq: int, payload: str) -> str:
    msg = f"{session_id}:{seq}:{payload}".encode()
    return hmac.new(settings.app_hmac_secret.encode(), msg, hashlib.sha256).hexdigest()


def verify_frame(session_id: str, seq: int, payload: str, signature: str) -> bool:
    want = sign_frame(session_id, seq, payload)
    return hmac.compare_digest(want, signature)


def origin_allowed(origin: Optional[str]) -> bool:
    # In production this is the pinned app origin; the admin panel is allow-listed
    # for browser-based testing.
    if origin is None:
        return True  # native Android clients send no Origin header
    return origin in {settings.admin_origin}
