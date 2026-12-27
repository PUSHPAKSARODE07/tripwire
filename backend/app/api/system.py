"""Health, Prometheus metrics, live logs and the WebSocket."""

from __future__ import annotations

import asyncio
import hmac
import json
import time

from fastapi import APIRouter, Depends, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.core.cache import cache, redis_health
from app.core.config import get_settings
from app.core.database import SessionLocal, query_stats
from app.core.errors import AppError
from app.core.logging import recent_logs
from app.core.realtime import hub
from app.core.security import current_user, require_admin, resolve_token
from app.firewall.judge import judge
from app.middleware.http import request_stats
from app.models import Policy, User
from app.services.policies import active_policy

health_router = APIRouter()
router = APIRouter()
STARTED = time.time()


@health_router.get("/health/live", tags=["Health"])
def live():
    return {"status": "ok"}


@health_router.get("/health/ready", tags=["Health"])
def ready(response: Response):
    """Ready means the database answers and a valid policy is active, so the firewall can decide."""
    checks = {"database": "ok", "policy": "ok"}
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
            db.query(Policy.id).limit(1).all()
            active_policy(db)
    except SQLAlchemyError:
        checks["database"] = "error"
    except AppError:
        checks["policy"] = "error"
    healthy = all(v == "ok" for v in checks.values())
    if not healthy:
        response.status_code = 503
    return {"status": "ok" if healthy else "unavailable", "checks": checks}


@health_router.get("/metrics", tags=["Health"], include_in_schema=False)
def prometheus(request: Request):
    token = get_settings().metrics_token
    if token and not hmac.compare_digest(request.headers.get("authorization", ""), f"Bearer {token}"):
        raise AppError(401, "not_authenticated", "A metrics token is required.")
    stats = {
        "tripwire_http_requests_total": request_stats["total"],
        "tripwire_http_errors_total": request_stats["errors"],
        "tripwire_http_seconds_total": round(request_stats["seconds"], 4),
        "tripwire_db_queries_total": query_stats["count"],
        "tripwire_db_seconds_total": round(query_stats["seconds"], 4),
        "tripwire_db_slowest_seconds": round(query_stats["slowest"], 4),
        "tripwire_cache_hits_total": cache.hits,
        "tripwire_cache_misses_total": cache.misses,
        "tripwire_websocket_connections": hub.connections,
        "tripwire_uptime_seconds": round(time.time() - STARTED),
    }
    return Response("".join(f"{k} {v}\n" for k, v in stats.items()), media_type="text/plain; version=0.0.4")


@router.get("/system/health", tags=["Health"])
def system_health(user: User = Depends(current_user)):
    started = time.perf_counter()
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
            dialect = db.get_bind().dialect.name
        database = {"status": "ok", "engine": dialect, "latency_ms": round((time.perf_counter() - started) * 1000, 2)}
    except SQLAlchemyError:
        database = {"status": "error", "detail": "The database is not reachable."}
    return {
        "api": {
            "status": "ok",
            "uptime_seconds": round(time.time() - STARTED),
            "environment": get_settings().environment,
        },
        "database": database,
        "redis": redis_health(),
        "websocket": {"status": "ok", "connections": hub.connections},
        "agent_provider": judge.health(),
        "cache": cache.stats(),
    }


@router.get("/system/logs", tags=["Health"])
def logs(limit: int = 100, admin: User = Depends(require_admin)):
    """The latest structured log lines from this instance. Evidence lives in the recorder, not here."""
    return list(recent_logs)[-max(1, min(limit, 500)) :][::-1]


def _authenticate(token: str) -> tuple[str, str] | None:
    with SessionLocal() as db:
        session = resolve_token(db, token)
        return (session.user_id, session.user.workspace_id) if session else None


@router.websocket("/ws")
async def websocket(socket: WebSocket):
    """The first message must be {"type": "auth", "token": "..."}. The token is never placed in the URL."""
    origin = socket.headers.get("origin")
    if origin and origin.rstrip("/") not in get_settings().cors_origin_list:
        await socket.close(code=4403)
        return
    await socket.accept()
    try:
        first = json.loads(await asyncio.wait_for(socket.receive_text(), timeout=10))
        token = first.get("token") if isinstance(first, dict) and first.get("type") == "auth" else None
        identity = await run_in_threadpool(_authenticate, token) if isinstance(token, str) else None
    except (TimeoutError, ValueError, WebSocketDisconnect, KeyError):
        identity = None
    if identity is None:
        await _close(socket, 4401)
        return
    queue = hub.register(socket, identity[1])

    async def reader() -> None:
        while True:  # only used to notice a disconnect; clients have nothing else to say
            await socket.receive_text()

    reading = asyncio.create_task(reader())
    waiting: asyncio.Task | None = None
    try:
        await socket.send_json({"type": "ready"})
        while True:
            waiting = waiting or asyncio.create_task(queue.get())
            await asyncio.wait({reading, waiting}, timeout=25, return_when=asyncio.FIRST_COMPLETED)
            if reading.done():
                break  # the client has gone
            if waiting.done():
                await socket.send_json(waiting.result())
                waiting = None
                continue
            # The heartbeat doubles as a session check, so a revoked session loses its feed.
            if await run_in_threadpool(_authenticate, token) is None:
                await _close(socket, 4401)
                break
            await socket.send_json({"type": "ping"})
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        if waiting:
            waiting.cancel()
        if reading.done():
            reading.exception()  # a disconnect is expected; mark it as seen
        reading.cancel()
        hub.unregister(socket)


async def _close(socket: WebSocket, code: int) -> None:
    try:
        await socket.close(code=code)
    except RuntimeError:
        pass
