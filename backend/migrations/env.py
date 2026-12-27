from __future__ import annotations

from alembic import context

from app.core.config import get_settings
from app.core.database import build_engine
from app.models import Base
from app.models.types import UTCDateTime


def render_item(kind, item, autogen_context):
    if kind == "type" and isinstance(item, UTCDateTime):
        autogen_context.imports.add("from app.models.types import UTCDateTime")
        return "UTCDateTime()"
    return False


def run() -> None:
    if context.is_offline_mode():
        context.configure(url=get_settings().database_url, target_metadata=Base.metadata, literal_binds=True)
        with context.begin_transaction():
            context.run_migrations()
        return
    engine = build_engine(get_settings())
    with engine.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=Base.metadata,
            render_item=render_item,
            render_as_batch=connection.dialect.name == "sqlite",
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


run()
