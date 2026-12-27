"""Structured JSON logs with request/run/user correlation and secret redaction."""

from __future__ import annotations

import json
import logging
import re
import sys
from collections import deque
from contextvars import ContextVar
from datetime import UTC, datetime

request_id_var: ContextVar[str | None] = ContextVar("request_id", default=None)
run_id_var: ContextVar[str | None] = ContextVar("run_id", default=None)
user_id_var: ContextVar[str | None] = ContextVar("user_id", default=None)

# Recent log lines for the admin log viewer. Evidence lives in the database, not here.
recent_logs: deque[dict] = deque(maxlen=500)

_SECRET = re.compile(
    r"(?i)(bearer\s+|password[\"'=:\s]+|api[_-]?key[\"'=:\s]+|secret[\"'=:\s]+|token[\"'=:\s]+)([^\s\"',}]{4,})"
)
_URL_CREDENTIALS = re.compile(r"://([^:/@\s]+):([^@\s]+)@")
_EXTRA = ("event_type", "outcome", "duration_ms", "error_code", "path", "method", "status", "module_name")


def redact(text: str) -> str:
    return _URL_CREDENTIALS.sub(r"://\1:***@", _SECRET.sub(r"\1***", text))


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "severity": getattr(record, "sev", record.levelname),
            "module": record.name,
            "message": redact(record.getMessage()),
            "request_id": request_id_var.get(),
            "run_id": run_id_var.get(),
            "user_id": user_id_var.get(),
        }
        for key in _EXTRA:
            if hasattr(record, key):
                entry[key] = getattr(record, key)
        if record.exc_info:
            entry["exception"] = redact(self.formatException(record.exc_info))
        entry = {k: v for k, v in entry.items() if v is not None}
        recent_logs.append(entry)
        return json.dumps(entry, default=str)


def configure_logging(level: str) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level.upper())
    logging.getLogger("uvicorn.access").disabled = True
    for noisy in ("uvicorn", "uvicorn.error"):
        logging.getLogger(noisy).handlers = []
        logging.getLogger(noisy).propagate = True
    logging.getLogger("httpx").setLevel("WARNING")
    logging.getLogger("pypdf").setLevel("ERROR")
