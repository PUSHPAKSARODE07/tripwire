"""Engine and session management with a bounded connection pool."""

from __future__ import annotations

import time
from collections.abc import Iterator

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings

# Rolling query statistics, exposed through /metrics.
query_stats = {"count": 0, "seconds": 0.0, "slowest": 0.0}


def build_engine(settings: Settings) -> Engine:
    if settings.is_sqlite:
        engine = create_engine(settings.database_url, connect_args={"check_same_thread": False, "timeout": 15})

        @event.listens_for(engine, "connect")
        def _pragmas(dbapi_conn, _record):  # pragma: no cover - driver callback
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.close()
    else:
        engine = create_engine(
            settings.database_url,
            pool_size=settings.db_pool_size,
            max_overflow=settings.db_max_overflow,
            pool_pre_ping=True,
            pool_recycle=settings.db_pool_recycle,
            pool_timeout=settings.db_pool_timeout,
            connect_args={"connect_timeout": settings.db_connect_timeout},
        )

    @event.listens_for(engine, "before_cursor_execute")
    def _before(conn, _cur, _stmt, _params, _ctx, _many):
        conn.info["query_started"] = time.perf_counter()

    @event.listens_for(engine, "after_cursor_execute")
    def _after(conn, _cur, _stmt, _params, _ctx, _many):
        elapsed = time.perf_counter() - conn.info.get("query_started", time.perf_counter())
        query_stats["count"] += 1
        query_stats["seconds"] += elapsed
        query_stats["slowest"] = max(query_stats["slowest"], elapsed)

    return engine


engine = build_engine(get_settings())
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
