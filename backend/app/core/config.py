"""Application settings. Everything secret comes from the environment."""

from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]
DEV_KEY_FILE = BACKEND_DIR / ".dev-audit-key"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=BACKEND_DIR / ".env", extra="ignore")

    environment: Literal["development", "test", "production"] = "development"
    log_level: str = "INFO"

    # Storage
    database_url: str = f"sqlite:///{BACKEND_DIR / 'tripwire.db'}"
    db_pool_size: int = 3
    db_max_overflow: int = 2
    db_pool_recycle: int = 280
    db_pool_timeout: int = 10
    db_connect_timeout: int = 15

    # Audit chain sealing key (HMAC-SHA256). Required in production.
    audit_hmac_key: str = ""

    # Sessions
    session_ttl_minutes: int = 480
    demo_ttl_minutes: int = 120
    demo_enabled: bool = True

    # Browser access
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    trusted_proxies: str = ""
    # A header that the hosting edge always overwrites with the visitor's address, such as X-Real-IP on
    # Railway. Leave it empty anywhere a client could set the header itself.
    client_ip_header: str = ""

    # Layer 2 judge. An empty model means "not configured".
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = ""
    ollama_timeout_seconds: float = 45.0
    openai_compat_enabled: bool = False
    openai_compat_base_url: str = ""
    openai_compat_api_key: str = ""
    openai_compat_model: str = ""

    # Optional Redis (cache, rate limits, event fan-out)
    redis_url: str = ""

    # Limits
    rate_limit_enabled: bool = True
    rate_login_per_minute: int = 10
    rate_run_per_minute: int = 30
    rate_upload_per_minute: int = 20
    rate_lab_per_minute: int = 20
    rate_demo_per_minute: int = 5
    max_upload_bytes: int = 5 * 1024 * 1024
    max_content_chars: int = 60_000
    max_pdf_pages: int = 40
    approval_ttl_minutes: int = 60

    # Optional bearer token protecting /metrics
    metrics_token: str = ""

    @field_validator("database_url")
    @classmethod
    def _normalise_db_url(cls, value: str) -> str:
        for prefix in ("postgres://", "postgresql://"):
            if value.startswith(prefix):
                return "postgresql+psycopg://" + value[len(prefix) :]
        return value

    @model_validator(mode="after")
    def _require_audit_key(self) -> Settings:
        if self.environment == "production":
            if len(self.audit_hmac_key) < 32:
                raise ValueError("AUDIT_HMAC_KEY must be set to at least 32 characters in production")
            if "*" in self.cors_origin_list:
                raise ValueError("CORS_ORIGINS must list exact origins in production")
        elif not self.audit_hmac_key:
            # Persist a local key so that chain seals survive a restart during development.
            if not DEV_KEY_FILE.exists():
                DEV_KEY_FILE.write_text(secrets.token_hex(32))
                DEV_KEY_FILE.chmod(0o600)
            self.audit_hmac_key = DEV_KEY_FILE.read_text().strip()
        return self

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip().rstrip("/") for o in self.cors_origins.split(",") if o.strip()]

    @property
    def trusted_proxy_list(self) -> list[str]:
        return [p.strip() for p in self.trusted_proxies.split(",") if p.strip()]

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")


@lru_cache
def get_settings() -> Settings:
    return Settings()
