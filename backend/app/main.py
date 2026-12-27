from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.exc import SQLAlchemyError

from app.api import auth, runs, security, system
from app.core.config import get_settings
from app.core.database import SessionLocal, engine
from app.core.errors import install_error_handlers
from app.core.logging import configure_logging
from app.core.realtime import hub
from app.middleware.http import HttpMiddleware
from app.services.runs import close_stale_runs

settings = get_settings()
configure_logging(settings.log_level)
log = logging.getLogger("tripwire")


@asynccontextmanager
async def lifespan(_: FastAPI):
    try:
        with SessionLocal() as db:
            close_stale_runs(db)
    except SQLAlchemyError:
        log.error("The database is not ready. Run 'alembic upgrade head' and 'python -m scripts.seed'.")
    await hub.start()
    log.info("Tripwire started", extra={"outcome": settings.environment})
    yield
    await hub.stop()
    engine.dispose()


app = FastAPI(
    title="Tripwire API",
    version="1.0.0",
    lifespan=lifespan,
    description="Intent-aware firewall and tamper-evident flight recorder for AI agents. All tools and money are simulated.",
)
install_error_handlers(app)
app.add_middleware(HttpMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    expose_headers=["X-Request-ID", "Retry-After"],
    max_age=600,
)
app.include_router(system.health_router)
app.include_router(system.health_router, prefix="/api/v1", include_in_schema=False)
for module in (auth, runs, security, system):
    app.include_router(module.router, prefix="/api/v1")
