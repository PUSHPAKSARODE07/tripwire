"""Fixed-window rate limits per IP and per user. Redis-backed when configured, in-process otherwise."""

from __future__ import annotations

import ipaddress
import threading
import time

import redis as redis_lib
from fastapi import Request

from app.core.cache import get_redis, mark_redis_down
from app.core.config import get_settings
from app.core.errors import AppError

_counts: dict[str, tuple[int, int]] = {}
_lock = threading.Lock()


def client_ip(request: Request) -> str:
    """Forwarded headers count only when the direct peer is a configured proxy, or when the operator has
    named a header that the hosting edge is known to overwrite.

    The chain is read from the right, skipping trusted proxies, so a client cannot spoof its address
    by sending its own X-Forwarded-For.
    """
    peer = request.client.host if request.client else "unknown"
    edge_header = get_settings().client_ip_header
    if edge_header:
        try:
            return str(ipaddress.ip_address(request.headers.get(edge_header, "").strip()))
        except ValueError:
            return peer
    networks = [ipaddress.ip_network(p, strict=False) for p in get_settings().trusted_proxy_list]

    def trusted(address: str) -> bool:
        try:
            return any(ipaddress.ip_address(address) in n for n in networks)
        except ValueError:
            return False

    if not trusted(peer):
        return peer
    for hop in reversed([h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]):
        if not trusted(hop):
            return hop
    return peer


def _hit(key: str) -> int:
    window = int(time.time() // 60)
    client = get_redis()
    if client:
        try:
            name = f"tripwire:rate:{key}:{window}"
            pipe = client.pipeline()
            pipe.incr(name)
            pipe.expire(name, 90)
            return int(pipe.execute()[0])
        except redis_lib.RedisError as exc:
            mark_redis_down(exc)
    with _lock:
        if len(_counts) > 5000:
            for stale in [k for k, (w, _) in _counts.items() if w != window]:
                del _counts[stale]
        seen, count = _counts.get(key, (window, 0))
        count = count + 1 if seen == window else 1
        _counts[key] = (window, count)
        return count


def reset_limits() -> None:
    with _lock:
        _counts.clear()


def rate_limit(bucket: str, setting: str):
    def dependency(request: Request) -> None:
        settings = get_settings()
        if not settings.rate_limit_enabled:
            return
        limit = getattr(settings, setting)
        keys = [f"{bucket}:ip:{client_ip(request)}"]
        user_id = getattr(request.state, "user_id", None)
        if user_id:
            keys.append(f"{bucket}:user:{user_id}")
        if max(_hit(k) for k in keys) > limit:
            retry = 60 - int(time.time() % 60)
            raise AppError(
                429,
                "rate_limited",
                f"Too many requests. Try again in {retry} seconds.",
                headers={"Retry-After": str(retry)},
            )

    return dependency
