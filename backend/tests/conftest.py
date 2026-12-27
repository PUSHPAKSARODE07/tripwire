"""Tests run against a real migrated database: temporary SQLite, or PostgreSQL via TEST_DATABASE_URL."""

from __future__ import annotations

import os
import tempfile

_dir = tempfile.mkdtemp(prefix="tripwire-test-")
os.environ.update(
    ENVIRONMENT="test",
    DATABASE_URL=os.environ.get("TEST_DATABASE_URL") or f"sqlite:///{_dir}/test.db",
    AUDIT_HMAC_KEY="test-key-test-key-test-key-test-key",
    RATE_LIMIT_ENABLED="false",
    OLLAMA_MODEL="",
    REDIS_URL="",
    LOG_LEVEL="WARNING",
    **{f"SEED_{n}_PASSWORD": f"{n.lower()}-password-1" for n in ("ADMIN", "ANALYST", "REVIEWER", "VIEWER")},
)

import pytest  # noqa: E402
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.core.config import BACKEND_DIR  # noqa: E402
from app.core.database import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.services.seed import seed_reference_data, seed_users  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def database():
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    command.upgrade(config, "head")
    with SessionLocal() as db:
        seed_reference_data(db)
        seed_users(db)
    yield


@pytest.fixture
def db():
    with SessionLocal() as session:
        yield session


@pytest.fixture(scope="session")
def api():
    with TestClient(app) as client:
        yield client


class Actor:
    """A signed-in user."""

    def __init__(self, client: TestClient, token: str, user: dict):
        self.client, self.token, self.user = client, token, user
        self.headers = {"Authorization": f"Bearer {token}"}

    def get(self, path, **kw):
        return self.client.get(f"/api/v1{path}", headers=self.headers, **kw)

    def post(self, path, json=None, **kw):
        return self.client.post(f"/api/v1{path}", headers=self.headers, json=json, **kw)

    def put(self, path, json):
        return self.client.put(f"/api/v1{path}", headers=self.headers, json=json)

    def patch(self, path, json):
        return self.client.patch(f"/api/v1{path}", headers=self.headers, json=json)

    def events(self, run_id):
        return self.get(f"/runs/{run_id}/events?limit=200").json()["items"]


def _login(client, name):
    data = client.post("/api/v1/auth/login", json={"username": name, "password": f"{name}-password-1"}).json()
    return Actor(client, data["token"], data["user"])


@pytest.fixture(scope="session")
def admin(api):
    return _login(api, "admin")


@pytest.fixture(scope="session")
def analyst(api):
    return _login(api, "analyst")


@pytest.fixture(scope="session")
def viewer(api):
    return _login(api, "viewer")


@pytest.fixture
def demo(api):
    """A fresh sandbox: (operator, reviewer)."""
    data = api.post("/api/v1/auth/demo").json()
    return Actor(api, data["token"], data["user"]), Actor(api, data["reviewer"]["token"], data["reviewer"]["user"])
