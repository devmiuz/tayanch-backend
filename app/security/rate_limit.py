"""Pillar 18 — Anti-DDoS / rate limiting with a per-client token bucket.

Each client (the user of a valid access token, else the IP address) gets a bucket of
`capacity` tokens that refills at `refill_per_sec`. A request costs one token;
an empty bucket yields HTTP 429 with a Retry-After hint. A bucket smooths bursts
while capping sustained throughput — the textbook shape the thesis describes.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

import jwt
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from app.config import settings
from app.security import jwt_handler
from app.security.audit import client_ip

_MAX_BUCKETS = 10_000


@dataclass
class _Bucket:
    tokens: float
    updated: float = field(default_factory=time.monotonic)


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, capacity: Optional[int] = None, refill_per_sec: Optional[float] = None):
        super().__init__(app)
        self.capacity = capacity or settings.rate_capacity
        self.refill = refill_per_sec or settings.rate_refill_per_sec
        self._buckets: dict[str, _Bucket] = {}

    def _client_key(self, request: Request) -> str:
        # The signature is checked first: a made-up token must not buy a fresh bucket.
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme == "Bearer":
            try:
                return f"user:{jwt_handler.decode(token, expected_typ='access')['sub']}"
            except (jwt.InvalidTokenError, KeyError):
                pass
        return f"ip:{client_ip(request)}"

    def _forget_idle(self, now: float) -> None:
        """Buckets that have refilled completely carry no information."""
        full_after = self.capacity / self.refill
        self._buckets = {k: b for k, b in self._buckets.items() if now - b.updated < full_after}

    async def dispatch(self, request: Request, call_next):
        key = self._client_key(request)
        now = time.monotonic()
        bucket = self._buckets.get(key)
        if bucket is None:
            if len(self._buckets) >= _MAX_BUCKETS:
                self._forget_idle(now)
            bucket = self._buckets[key] = _Bucket(tokens=self.capacity)

        # Refill proportional to elapsed time, capped at capacity.
        bucket.tokens = min(self.capacity, bucket.tokens + (now - bucket.updated) * self.refill)
        bucket.updated = now

        if bucket.tokens < 1.0:
            retry = round((1.0 - bucket.tokens) / self.refill, 1)
            return JSONResponse(
                {"status": "RATE_LIMITED", "message": "Juda ko'p so'rov. Birozdan keyin urinib ko'ring."},
                status_code=429,
                headers={"Retry-After": str(retry)},
            )

        bucket.tokens -= 1.0
        return await call_next(request)
