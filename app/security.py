"""API-key auth + rate limiting for the prototype's own API.

- Admin endpoints require header ``X-API-Key`` when the environment
  variable ``BANKSHIELD_API_KEY`` is set. No secret is hardcoded; when
  the variable is unset (local demo) auth is disabled and /health says
  so honestly.
- A per-IP token-bucket rate limiter protects every endpoint
  (``BANKSHIELD_RATE_LIMIT_PER_MIN``, default 300).
"""
from __future__ import annotations

import os
import secrets
import threading
import time

from fastapi import Header, HTTPException, Request
from fastapi.responses import JSONResponse


def api_key_configured() -> bool:
    return bool(os.environ.get("BANKSHIELD_API_KEY"))


async def require_api_key(x_api_key: str | None = Header(default=None)) -> None:
    expected = os.environ.get("BANKSHIELD_API_KEY")
    if not expected:
        return  # local demo mode — documented, health endpoint reports it
    if not x_api_key or not secrets.compare_digest(x_api_key, expected):
        raise HTTPException(401, "valid X-API-Key header required")


class TokenBucketLimiter:
    """Per-key token bucket: capacity = limit, refill = limit/minute."""

    def __init__(self, limit_per_minute: int = 300):
        self.limit = max(1, limit_per_minute)
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        with self._lock:
            tokens, last = self._buckets.get(key, (float(self.limit), now))
            tokens = min(float(self.limit),
                         tokens + (now - last) * self.limit / 60.0)
            if tokens >= 1.0:
                self._buckets[key] = (tokens - 1.0, now)
                return True
            self._buckets[key] = (tokens, now)
            return False


def rate_limit_middleware(app, limiter: TokenBucketLimiter):
    @app.middleware("http")
    async def _limit(request: Request, call_next):
        client = request.client.host if request.client else "unknown"
        # app.state override lets tests/deployments tune without restart
        active = getattr(request.app.state, "rate_limiter", limiter)
        if not active.allow(client):
            return JSONResponse(
                {"detail": "rate limit exceeded — slow down"},
                status_code=429, headers={"Retry-After": "60"})
        return await call_next(request)
    return _limit
