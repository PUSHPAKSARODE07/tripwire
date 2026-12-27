"""Password hashing, opaque session tokens and RBAC dependencies."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from datetime import timedelta

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.enums import Role
from app.core.errors import AppError
from app.core.logging import user_id_var
from app.models import User, UserSession, utcnow

_N, _R, _P = 2**14, 8, 1
_bearer = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return f"scrypt${_N}${_R}${_P}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


# Verified when the username is unknown, so that response time does not reveal which usernames exist.
_DUMMY_HASH = hash_password(secrets.token_hex(16))


def verify_password(password: str, stored: str | None) -> bool:
    known = stored is not None
    _, n, r, p, salt, digest = (stored or _DUMMY_HASH).split("$")
    expected = base64.b64decode(digest)
    actual = hashlib.scrypt(
        password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), dklen=len(expected)
    )
    return hmac.compare_digest(actual, expected) and known


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(db: Session, user: User, ttl_minutes: int) -> tuple[str, UserSession]:
    token = secrets.token_urlsafe(32)
    now = utcnow()
    record = UserSession(
        token_hash=_hash_token(token),
        user_id=user.id,
        created_at=now,
        expires_at=now + timedelta(minutes=ttl_minutes),
    )
    db.add(record)
    return token, record


def resolve_token(db: Session, token: str) -> UserSession | None:
    record = db.get(UserSession, _hash_token(token))
    if record is None or record.revoked_at or record.expires_at <= utcnow() or not record.user.is_active:
        return None
    return record


def current_session(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> UserSession:
    record = resolve_token(db, credentials.credentials) if credentials else None
    if record is None:
        raise AppError(401, "not_authenticated", "Sign in to continue.")
    user_id_var.set(record.user_id)
    request.state.user_id = record.user_id
    return record


def current_user(session: UserSession = Depends(current_session)) -> User:
    return session.user


def require_role(*roles: Role):
    def dependency(user: User = Depends(current_user)) -> User:
        if user.role not in roles:
            raise AppError(403, "forbidden", f"This needs one of these roles: {', '.join(roles)}.")
        return user

    return dependency


require_operator = require_role(Role.ADMIN, Role.ANALYST)
require_admin = require_role(Role.ADMIN)
