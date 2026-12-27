"""Regenerate API_DOCUMENTATION.md and DATABASE_SCHEMA.md from the code: `python -m scripts.gen_docs`."""

from __future__ import annotations

from collections import defaultdict

from sqlalchemy import CheckConstraint, UniqueConstraint

from app.core.config import BACKEND_DIR
from app.main import app
from app.models import Base

ROOT = BACKEND_DIR.parent

API_INTRO = """# API documentation

Generated from the running code with `python -m scripts.gen_docs`. Interactive documentation is served at
`/docs`, and the machine-readable schema at `/openapi.json`.

- Base path: `/api/v1`. Health checks and `/metrics` are also at the root.
- Sign in with `POST /auth/login` or `POST /auth/demo`, then send `Authorization: Bearer <token>`.
- Errors always look like `{"error": {"code", "message", "request_id", "details"}}`.
- Lists return `{"items", "total", "limit", "offset"}`.
- A request over a limit gets status 429 with a `Retry-After` header.
- Another workspace's record gives 404, the same as one that does not exist.

## WebSocket

Connect to `/api/v1/ws`. The first message must be `{"type": "auth", "token": "<token>"}`, within 10 seconds. The
token is never put in the address, because addresses end up in logs. The server then sends:

| Message | Meaning |
| --- | --- |
| `{"type": "ready"}` | Signed in |
| `{"type": "event", "run_id", "seq", "event_type", "tool", "decision", "severity", ...}` | A recorder event was committed |
| `{"type": "run", "run_id", "status", "outcome"}` | A run changed state |
| `{"type": "approval", "approval_id", "status"}` | An approval request changed state |
| `{"type": "ping"}` | Heartbeat every 25 seconds |

Close code 4401 means the session is not valid, and 4403 that the web origin is not allowed. Messages are
notifications only. After a reconnect, call `GET /recorder/events?after=<stream_id>` to catch up.

## Endpoints
"""

SCHEMA_INTRO = """# Database schema

Generated from the SQLAlchemy models with `python -m scripts.gen_docs`. Alembic migrations in
`backend/migrations` create it. The same migration runs on PostgreSQL and SQLite.

- IDs are UUIDs, times are UTC, and money is `NUMERIC(14, 2)`.
- `run_events` and `audit_records` are append-only: database triggers reject `UPDATE`, `DELETE` and (on PostgreSQL) `TRUNCATE`.
- `uq_tx_paid_once` is a partial unique index, so the database itself refuses to pay one invoice twice.
- Large lists use indexed filters and pages of at most 200 rows.

## Diagram
"""


def api_docs() -> str:
    groups: dict[str, list[str]] = defaultdict(list)
    for path, methods in app.openapi()["paths"].items():
        for method, operation in methods.items():
            summary = (operation.get("description") or operation["summary"]).split("\n\n")[0].replace("\n", " ")
            groups[operation.get("tags", ["Other"])[0]].append(f"| {method.upper()} | `{path}` | {summary} |")
    parts = [API_INTRO]
    for name, rows in groups.items():
        parts.append(f"\n### {name}\n\n| Method | Path | Purpose |\n| --- | --- | --- |\n" + "\n".join(rows) + "\n")
    return "".join(parts)


def schema_docs() -> str:
    tables = Base.metadata.sorted_tables
    links = sorted({(fk.column.table.name, t.name) for t in tables for fk in t.foreign_keys})
    parts = [SCHEMA_INTRO, "\n```mermaid\nerDiagram\n"]
    parts += [f"  {parent} ||--o{{ {child} : has\n" for parent, child in links]
    parts.append(
        "```\n\nStandalone tables: "
        + ", ".join(f"`{t.name}`" for t in tables if not t.foreign_keys and t.name not in {p for p, _ in links})
        + ".\n\n## Tables\n"
    )
    for table in sorted(tables, key=lambda t: t.name):
        parts.append(f"\n### {table.name}\n\n| Column | Type | Notes |\n| --- | --- | --- |\n")
        for column in table.columns:
            kind = "TIMESTAMP (UTC)" if "UTCDateTime" in type(column.type).__name__ else str(column.type)
            notes = ["primary key"] if column.primary_key else []
            notes += [f"references `{fk.target_fullname}`" for fk in column.foreign_keys]
            notes += ["unique"] if column.unique else []
            notes += ["optional"] if column.nullable else []
            parts.append(f"| `{column.name}` | {kind} | {', '.join(notes)} |\n")
        indexes = [
            f"`{i.name}` ({', '.join(c.name for c in i.columns)}{', unique' if i.unique else ''})"
            for i in sorted(table.indexes, key=lambda i: i.name)
        ]
        rules = [
            f"`{c.name}`" for c in table.constraints if isinstance(c, (CheckConstraint, UniqueConstraint)) and c.name
        ]
        if indexes:
            parts.append(f"\nIndexes: {'; '.join(indexes)}.\n")
        if rules:
            parts.append(f"\nConstraints: {', '.join(sorted(rules))}.\n")
    return "".join(parts)


if __name__ == "__main__":
    (ROOT / "API_DOCUMENTATION.md").write_text(api_docs(), encoding="utf-8")
    (ROOT / "DATABASE_SCHEMA.md").write_text(schema_docs(), encoding="utf-8")
    print("Wrote API_DOCUMENTATION.md and DATABASE_SCHEMA.md")
