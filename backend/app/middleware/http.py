"""Request IDs, access logs, security headers and a request-size cap, as one ASGI middleware."""

from __future__ import annotations

import json
import logging
import re
import time
import uuid

from starlette.datastructures import Headers, MutableHeaders

from app.core.config import get_settings
from app.core.logging import request_id_var, run_id_var, user_id_var

log = logging.getLogger("tripwire.http")
request_stats = {"total": 0, "errors": 0, "seconds": 0.0}

_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


class _TooLarge(Exception):
    pass


class HttpMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = Headers(scope=scope)
        supplied = headers.get("x-request-id", "")
        request_id = supplied if re.fullmatch(r"[\w-]{8,36}", supplied) else str(uuid.uuid4())
        request_id_var.set(request_id)
        run_id_var.set(None)
        user_id_var.set(None)
        started, status = time.perf_counter(), 500
        cap = get_settings().max_upload_bytes + 64 * 1024
        received, started_response = 0, False

        async def limited_receive():
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > cap:
                raise _TooLarge
            return message

        async def send_with_headers(message):
            nonlocal status, started_response
            if message["type"] == "http.response.start":
                started_response = True
                status = message["status"]
                out = MutableHeaders(scope=message)
                out["X-Request-ID"] = request_id
                for name, value in _HEADERS.items():
                    out[name] = value
                if scope["path"].startswith("/api"):
                    out["Cache-Control"] = "no-store"
                    out["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
                if get_settings().environment == "production":
                    out["Strict-Transport-Security"] = "max-age=31536000"
            await send(message)

        try:
            declared = headers.get("content-length", "0")
            if declared.isdigit() and int(declared) > cap:
                raise _TooLarge
            await self.app(scope, limited_receive, send_with_headers)
        except _TooLarge:
            body = json.dumps(
                {
                    "error": {
                        "code": "too_large",
                        "message": "The request is too large.",
                        "request_id": request_id,
                        "details": None,
                    }
                }
            ).encode()
            await send_with_headers(
                {"type": "http.response.start", "status": 413, "headers": [(b"content-type", b"application/json")]}
            )
            await send({"type": "http.response.body", "body": body})
        except Exception as exc:
            # Answered here, inside the CORS middleware, so that browsers can read the error.
            log.error("unhandled error", exc_info=exc, extra={"error_code": "internal_error"})
            if started_response:
                raise
            body = json.dumps(
                {
                    "error": {
                        "code": "internal_error",
                        "message": "Something went wrong on the server.",
                        "request_id": request_id,
                        "details": None,
                    }
                }
            ).encode()
            await send_with_headers(
                {"type": "http.response.start", "status": 500, "headers": [(b"content-type", b"application/json")]}
            )
            await send({"type": "http.response.body", "body": body})
        finally:
            elapsed = time.perf_counter() - started
            request_stats["total"] += 1
            request_stats["seconds"] += elapsed
            request_stats["errors"] += status >= 500
            if not scope["path"].startswith(("/health", "/metrics")):
                log.info(
                    "request",
                    extra={
                        "method": scope["method"],
                        "path": scope["path"],
                        "status": status,
                        "duration_ms": round(elapsed * 1000, 1),
                    },
                )
