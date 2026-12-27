"""Policy storage. Every edit creates an immutable version; exactly one policy is active."""

from __future__ import annotations

from functools import lru_cache

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.models import Policy, PolicyVersion, User, utcnow
from app.policies.schema import PolicyDocument, parse_policy, policy_digest


@lru_cache(maxsize=32)
def _parsed(digest: str, text: str) -> PolicyDocument:
    return parse_policy(text)


def version_label(policy: Policy, version: PolicyVersion) -> str:
    return f"{policy.name}@v{version.version}#{version.sha256[:8]}"[:80]


def active_policy(db: Session) -> tuple[PolicyDocument, str]:
    """Read the active pointer from the database every time; only parsing is cached, by content hash."""
    row = db.execute(
        select(Policy, PolicyVersion)
        .join(PolicyVersion, PolicyVersion.policy_id == Policy.id)
        .where(Policy.is_active.is_(True), PolicyVersion.version == Policy.current_version)
    ).first()
    if row is None:
        raise AppError(
            503, "no_active_policy", "No policy is active, so every action is denied. Activate a policy first."
        )
    policy, version = row
    if policy_digest(version.yaml_text) != version.sha256:
        raise AppError(
            503, "policy_corrupt", "The active policy does not match its stored hash. Every action is denied."
        )
    return _parsed(version.sha256, version.yaml_text), version_label(policy, version)


def create_policy(db: Session, user: User | None, text: str, *, activate: bool = False) -> Policy:
    document = parse_policy(text)
    if db.scalar(select(Policy.id).where(Policy.name == document.name)):
        raise AppError(409, "policy_exists", f"A policy named {document.name} already exists. Edit it instead.")
    policy = Policy(name=document.name, description=document.description, current_version=1, is_active=False)
    db.add(policy)
    db.flush()
    _add_version(db, policy, 1, text, user)
    if activate:
        activate_policy(db, policy)
    return policy


def update_policy(db: Session, policy: Policy, user: User, text: str) -> Policy:
    document = parse_policy(text)
    if document.name != policy.name:
        raise AppError(422, "policy_renamed", f"The name in the YAML must stay {policy.name}.")
    policy.current_version += 1
    policy.description, policy.updated_at = document.description, utcnow()
    _add_version(db, policy, policy.current_version, text, user)
    return policy


def _add_version(db: Session, policy: Policy, number: int, text: str, user: User | None) -> None:
    db.add(
        PolicyVersion(
            policy_id=policy.id,
            version=number,
            yaml_text=text,
            sha256=policy_digest(text),
            created_by=user.id if user else None,
        )
    )
    db.flush()


def activate_policy(db: Session, policy: Policy) -> None:
    db.execute(update(Policy).where(Policy.id != policy.id).values(is_active=False))
    policy.is_active, policy.updated_at = True, utcnow()
    db.flush()
