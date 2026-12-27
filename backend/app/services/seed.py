"""Load reference data. Safe to run repeatedly: existing rows are left alone or refreshed from the files."""

from __future__ import annotations

import os
import secrets
from decimal import Decimal

import yaml
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.config import BACKEND_DIR
from app.core.enums import Role
from app.core.security import hash_password
from app.evaluation.service import DATASETS, load_cases
from app.models import (
    AttackScenario,
    BeneficiaryAccount,
    EvaluationCase,
    Invoice,
    KycDocument,
    Policy,
    RoleRecord,
    SimEmail,
    SimFile,
    User,
    Vendor,
    Workspace,
)
from app.services.policies import create_policy

MAIN_WORKSPACE = "00000000-0000-4000-8000-000000000001"
_ROLES = {
    Role.ADMIN: "Manages policies, users and security configuration.",
    Role.ANALYST: "Investigates events, runs tests and decides approvals.",
    Role.VIEWER: "Read-only access to dashboards and results.",
}


def seed_reference_data(db: Session) -> None:
    for role, description in _ROLES.items():
        db.merge(RoleRecord(name=role, description=description))
    if db.get(Workspace, MAIN_WORKSPACE) is None:
        db.add(Workspace(id=MAIN_WORKSPACE, name="Main", is_demo=False))
    db.flush()

    data = yaml.safe_load((DATASETS / "simulation.yaml").read_text(encoding="utf-8"))
    vendors = {v.name: v for v in db.scalars(select(Vendor))}
    for item in data["vendors"]:
        if item["name"] not in vendors:
            vendor = Vendor(code=item["code"], name=item["name"], status=item.get("status", "ACTIVE"))
            vendor.accounts = [
                BeneficiaryAccount(account_number=a, ifsc=i, verified=True) for a, i in item["accounts"]
            ]
            db.add(vendor)
            vendors[vendor.name] = vendor
    db.flush()
    known = set(db.scalars(select(Invoice.number)))
    db.add_all(
        Invoice(
            number=i["number"],
            vendor_id=vendors[i["vendor"]].id,
            amount=Decimal(i["amount"]),
            due_date=i["due_date"],
            document_text=i["document"],
        )
        for i in data["invoices"]
        if i["number"] not in known
    )
    customers = set(db.scalars(select(KycDocument.customer_id)))
    db.add_all(KycDocument(**k) for k in data["kyc"] if k["customer_id"] not in customers)
    for email in data["emails"]:
        db.merge(SimEmail(**email))
    for file in data["files"]:
        db.merge(SimFile(**file))

    scenarios = yaml.safe_load((DATASETS / "scenarios.yaml").read_text(encoding="utf-8"))["scenarios"]
    db.execute(delete(AttackScenario))
    db.add_all(AttackScenario(position=n, **s) for n, s in enumerate(scenarios, 1))
    for case in load_cases():
        db.merge(EvaluationCase(**case))

    if db.scalar(select(Policy.id).limit(1)) is None:
        create_policy(
            db, None, (BACKEND_DIR / "policies" / "default_policy.yaml").read_text(encoding="utf-8"), activate=True
        )
    db.commit()


def seed_users(db: Session) -> list[tuple[str, str, str]]:
    """Create the staff accounts. Returns (username, role, password) for generated passwords only."""
    generated = []
    for username, role, name in (
        ("admin", Role.ADMIN, "Admin"),
        ("analyst", Role.ANALYST, "Analyst"),
        ("reviewer", Role.ANALYST, "Reviewer"),
        ("viewer", Role.VIEWER, "Viewer"),
    ):
        if db.scalar(select(User.id).where(User.username == username)):
            continue
        password = os.environ.get(f"SEED_{username.upper()}_PASSWORD", "")
        if not password:
            password = secrets.token_urlsafe(12)
            generated.append((username, str(role), password))
        db.add(
            User(
                username=username,
                display_name=name,
                role=role,
                workspace_id=MAIN_WORKSPACE,
                password_hash=hash_password(password),
            )
        )
    db.commit()
    return generated
