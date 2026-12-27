"""Small cache for low-risk data, with Redis when configured and memory otherwise.

Never put authorisation decisions, approval states or credentials in here.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Callable
from typing import Any

import redis as redis_lib

from app.core.config import get_settings

log = logging.getLogger("tripwire.cache")
_client: redis_lib.Redis | None = None
_client_ready = False
_down_until = 0.0


def get_redis() -> redis_lib.Redis | None:
    """The Redis client, or None when it is not configured or failed in the last 15 seconds."""
    global _client, _client_ready
    if not _client_ready:
        url = get_settings().redis_url
        _client = redis_lib.from_url(url, socket_timeout=1.5, socket_connect_timeout=1.5) if url else None
        _client_ready = True
    return _client if time.monotonic() >= _down_until else None


def mark_redis_down(exc: Exception) -> None:
    global _down_until
    _down_until = time.monotonic() + 15
    log.warning("redis unavailable, using the in-process fallback: %s", type(exc).__name__)


def redis_health() -> dict[str, str]:
    if not get_settings().redis_url:
        return {"status": "not_configured", "detail": "Using in-process cache and rate limits."}
    client = get_redis()
    if client is None:
        return {"status": "degraded", "detail": "Redis is not responding. Using the in-process fallback."}
    try:
        client.ping()
        return {"status": "ok"}
    except redis_lib.RedisError as exc:
        mark_redis_down(exc)
        return {"status": "degraded", "detail": "Redis is not responding. Using the in-process fallback."}


class Cache:
    def __init__(self) -> None:
        self._local: dict[str, tuple[float, str]] = {}
        self._lock = threading.Lock()
        self.hits = self.misses = 0

    def _read(self, key: str) -> str | None:
        client = get_redis()
        if client:
            try:
                value = client.get(f"tripwire:cache:{key}")
                return value.decode() if value is not None else None
            except redis_lib.RedisError as exc:
                mark_redis_down(exc)
        with self._lock:
            expires, value = self._local.get(key, (0.0, ""))
            return value if expires > time.monotonic() else None

    def _write(self, key: str, value: str, ttl: int) -> None:
        client = get_redis()
        if client:
            try:
                client.setex(f"tripwire:cache:{key}", ttl, value)
                return
            except redis_lib.RedisError as exc:
                mark_redis_down(exc)
        with self._lock:
            if len(self._local) > 500:
                now = time.monotonic()
                self._local = {k: v for k, v in self._local.items() if v[0] > now}
            self._local[key] = (time.monotonic() + ttl, value)

    def get_or_set(self, key: str, ttl: int, build: Callable[[], Any]) -> Any:
        cached = self._read(key)
        if cached is not None:
            self.hits += 1
            return json.loads(cached)
        self.misses += 1
        value = json.loads(json.dumps(build(), default=str))
        self._write(key, json.dumps(value), ttl)
        return value

    def invalidate(self, *keys: str) -> None:
        client = get_redis()
        if client:
            try:
                client.delete(*[f"tripwire:cache:{k}" for k in keys])
            except redis_lib.RedisError as exc:
                mark_redis_down(exc)
        with self._lock:
            for key in keys:
                self._local.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._local.clear()

    def stats(self) -> dict[str, Any]:
        total = self.hits + self.misses
        return {"hits": self.hits, "misses": self.misses, "hit_rate": round(self.hits / total, 3) if total else None}


cache = Cache()
