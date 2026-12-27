"""One error shape for the whole API: {"error": {code, message, request_id, details}}."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError, OperationalError
from starlette.exceptions import HTTPException

from app.core.logging import request_id_var

log = logging.getLogger("tripwire.errors")


class AppError(Exception):
    def __init__(self, status: int, code: str, message: str, details: Any = None, headers=None):
        super().__init__(message)
        self.status, self.code, self.message, self.details = status, code, message, details
        self.headers = headers


def _body(code: str, message: str, details: Any = None) -> dict:
    return {"error": {"code": code, "message": message, "request_id": request_id_var.get(), "details": details}}


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error(_: Request, exc: AppError):
        return JSONResponse(_body(exc.code, exc.message, exc.details), exc.status, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError):
        # Input values are left out: they may contain passwords.
        details = [{"field": ".".join(str(p) for p in e["loc"][1:]), "message": e["msg"]} for e in exc.errors()]
        return JSONResponse(_body("validation_error", "Some fields are not valid.", details), 422)

    @app.exception_handler(HTTPException)
    async def _http(_: Request, exc: HTTPException):
        return JSONResponse(_body("http_error", str(exc.detail)), exc.status_code)

    @app.exception_handler(IntegrityError)
    async def _conflict(_: Request, exc: IntegrityError):
        log.warning("integrity error", extra={"error_code": "conflict"})
        return JSONResponse(_body("conflict", "That change conflicts with an existing record."), 409)

    @app.exception_handler(OperationalError)
    async def _db_down(_: Request, exc: OperationalError):
        log.error("database unavailable", exc_info=exc, extra={"error_code": "database_unavailable"})
        return JSONResponse(_body("database_unavailable", "The database is not reachable. Try again."), 503)
