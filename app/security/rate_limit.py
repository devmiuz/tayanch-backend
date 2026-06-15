"""Pillar 18 — Anti-DDoS / rate limiting with a per-client token bucket.

Each client (keyed by auth subject when present, else IP) gets a bucket of
`capacity` tokens that refills at `refill_per_sec`. A request costs one token;
an empty bucket yields HTTP 429 with a Retry-After hint. A bucket smooths bursts
while capping sustained throughput — the textbook shape the thesis describes.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from app.config import settings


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
        auth = request.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            return f"tok:{auth[7:40]}"  # coarse identity without decoding here
        client = request.client
        return f"ip:{client.host if client else 'unknown'}"

    async def dispatch(self, request: Request, call_next):
        key = self._client_key(request)
        now = time.monotonic()
        bucket = self._buckets.get(key)
        if bucket is None:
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
