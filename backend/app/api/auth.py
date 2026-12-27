from __future__ import annotations

import secrets

from fastapi import APIRouter, Depends
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.enums import Role
from app.core.errors import AppError
from app.core.security import (
    create_session,
    current_session,
    current_user,
    hash_password,
    require_admin,
    verify_password,
)
from app.middleware.ratelimit import rate_limit
from app.models import User, UserSession, Workspace, utcnow
from app.schemas import DemoOut, LoginRequest, SessionOut, UserCreate, UserOut, UserUpdate
from app.services.audit import audit
from app.services.seed import MAIN_WORKSPACE

router = APIRouter()


def _session_out(db: Session, user: User, ttl: int) -> SessionOut:
    token, record = create_session(db, user, ttl)
    return SessionOut(token=token, expires_at=record.expires_at, user=UserOut.model_validate(user))


@router.post(
    "/auth/login",
    response_model=SessionOut,
    tags=["Authentication"],
    dependencies=[Depends(rate_limit("login", "rate_login_per_minute"))],
)
def login(body: LoginRequest, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.username == body.username.strip().lower()))
    if not verify_password(body.password, user.password_hash if user else None) or not user.is_active:
        audit(db, None, "auth.login", outcome="DENIED", username=body.username)
        db.commit()
        raise AppError(401, "bad_credentials", "The username or password is not correct.")
    session = _session_out(db, user, get_settings().session_ttl_minutes)
    audit(db, user, "auth.login")
    db.commit()
    return session


@router.post(
    "/auth/demo",
    response_model=DemoOut,
    tags=["Authentication"],
    dependencies=[Depends(rate_limit("demo", "rate_demo_per_minute"))],
)
def demo(db: Session = Depends(get_db)):
    """Open a private sandbox with two identities, so that approvals can be shown without a second person."""
    settings = get_settings()
    if not settings.demo_enabled:
        raise AppError(403, "demo_disabled", "The public demo is switched off.")
    tag = secrets.token_hex(4)
    workspace = Workspace(name=f"Demo {tag}", is_demo=True)
    db.add(workspace)
    db.flush()
    operator, reviewer = (
        User(
            username=f"{kind}-{tag}",
            display_name=name,
            role=Role.ANALYST,
            workspace_id=workspace.id,
            is_demo=True,
            is_active=True,
        )
        for kind, name in (("demo", "Demo analyst"), ("reviewer", "Demo reviewer"))
    )
    db.add_all([operator, reviewer])
    db.flush()
    first, second = (_session_out(db, u, settings.demo_ttl_minutes) for u in (operator, reviewer))
    audit(db, operator, "auth.demo")
    db.commit()
    return DemoOut(**first.model_dump(), reviewer=second)


@router.post("/auth/logout", status_code=204, tags=["Authentication"])
def logout(session: UserSession = Depends(current_session), db: Session = Depends(get_db)):
    session.revoked_at = utcnow()
    audit(db, session.user, "auth.logout")
    db.commit()


@router.get("/auth/me", response_model=UserOut, tags=["Authentication"])
def me(user: User = Depends(current_user)):
    return user


@router.get("/users", response_model=list[UserOut], tags=["Users"])
def list_users(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    return db.scalars(
        select(User).where(User.workspace_id == admin.workspace_id).order_by(User.username).limit(200)
    ).all()


@router.post("/users", response_model=UserOut, status_code=201, tags=["Users"])
def create_user(body: UserCreate, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    if db.scalar(select(User.id).where(User.username == body.username)):
        raise AppError(409, "username_taken", "That username is already in use.")
    user = User(
        username=body.username,
        display_name=body.display_name,
        role=body.role,
        workspace_id=MAIN_WORKSPACE,
        password_hash=hash_password(body.password),
        is_demo=False,
        is_active=True,
    )
    db.add(user)
    audit(db, admin, "user.create", body.username, role=body.role)
    db.commit()
    return user


@router.patch("/users/{user_id}", response_model=UserOut, tags=["Users"])
def update_user(user_id: str, body: UserUpdate, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.id == user_id, User.workspace_id == admin.workspace_id))
    if user is None:
        raise AppError(404, "not_found", "That user does not exist.")
    if user.id == admin.id:
        raise AppError(409, "own_account", "You cannot change your own role or deactivate yourself.")
    if body.role is not None:
        user.role = body.role
    if body.is_active is not None:
        user.is_active = body.is_active
    if body.is_active is False:
        db.execute(
            update(UserSession)
            .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
            .values(revoked_at=utcnow())
        )
    audit(db, admin, "user.update", user.username, **body.model_dump(exclude_none=True))
    db.commit()
    return user
