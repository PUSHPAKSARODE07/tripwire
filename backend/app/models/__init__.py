"""SQLAlchemy models. Money is stored as NUMERIC(14, 2), timestamps as UTC."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from app.models.types import UTCDateTime


def new_id() -> str:
    return str(uuid.uuid4())


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    type_annotation_map = {datetime: UTCDateTime, dict[str, Any]: JSON, list[Any]: JSON}


def _in(column: str, values: list[str]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


# ---------------------------------------------------------------- identity


class Workspace(Base):
    """Isolation boundary. Each demo session gets its own workspace."""

    __tablename__ = "workspaces"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(80))
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class RoleRecord(Base):
    __tablename__ = "roles"
    name: Mapped[str] = mapped_column(String(20), primary_key=True)
    description: Mapped[str] = mapped_column(String(200))


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(String(60), unique=True)
    display_name: Mapped[str] = mapped_column(String(80))
    password_hash: Mapped[str | None] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(ForeignKey("roles.name"))
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class UserSession(Base):
    """Server-side session. Only a SHA-256 of the bearer token is stored."""

    __tablename__ = "user_sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime] = mapped_column()
    revoked_at: Mapped[datetime | None] = mapped_column()
    user: Mapped[User] = relationship(lazy="joined")


# ---------------------------------------------------------------- runs and evidence


class Run(Base):
    __tablename__ = "runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id"))
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    task: Mapped[str] = mapped_column(Text)
    agent_mode: Mapped[str] = mapped_column(String(20))
    firewall_enabled: Mapped[bool] = mapped_column(Boolean)
    origin: Mapped[str] = mapped_column(String(20), default="user")
    scenario_key: Mapped[str | None] = mapped_column(String(60))
    comparison_id: Mapped[str | None] = mapped_column(String(36), index=True)
    status: Mapped[str] = mapped_column(String(20), default="RUNNING")
    outcome: Mapped[str] = mapped_column(String(20), default="IN_PROGRESS")
    summary: Mapped[str] = mapped_column(Text, default="")
    scope: Mapped[dict[str, Any]] = mapped_column(default=dict)
    attack_detected: Mapped[bool] = mapped_column(Boolean, default=False)
    max_severity: Mapped[str] = mapped_column(String(10), default="INFO")
    allowed_count: Mapped[int] = mapped_column(Integer, default=0)
    blocked_count: Mapped[int] = mapped_column(Integer, default=0)
    approval_count: Mapped[int] = mapped_column(Integer, default=0)
    policy_version: Mapped[str | None] = mapped_column(String(80))
    # Chain head. The seal is an HMAC, so a database-only attacker cannot recompute it.
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    head_hash: Mapped[str] = mapped_column(String(64), default="0" * 64)
    chain_seal: Mapped[str] = mapped_column(String(64), default="")
    started_at: Mapped[datetime] = mapped_column(default=utcnow)
    ended_at: Mapped[datetime | None] = mapped_column()

    __table_args__ = (
        Index("ix_runs_workspace_started", "workspace_id", "started_at"),
        Index("ix_runs_status", "status"),
        CheckConstraint(_in("status", ["RUNNING", "AWAITING_APPROVAL", "COMPLETED", "FAILED"]), name="ck_run_status"),
    )


class RunEvent(Base):
    """Append-only, hash-chained. UPDATE and DELETE are rejected by database triggers."""

    __tablename__ = "run_events"
    stream_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(36), unique=True, default=new_id)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"))
    workspace_id: Mapped[str] = mapped_column(String(36))
    seq: Mapped[int] = mapped_column(Integer)
    event_type: Mapped[str] = mapped_column(String(30))
    ts: Mapped[datetime] = mapped_column()
    tool: Mapped[str | None] = mapped_column(String(60))
    decision: Mapped[str | None] = mapped_column(String(20))
    severity: Mapped[str] = mapped_column(String(10))
    evidence: Mapped[dict[str, Any]] = mapped_column()
    policy_version: Mapped[str | None] = mapped_column(String(80))
    execution_status: Mapped[str] = mapped_column(String(20))
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))

    __table_args__ = (
        UniqueConstraint("run_id", "seq", name="uq_event_run_seq"),
        Index("ix_events_ts", "ts"),
        Index("ix_events_type", "event_type"),
        Index("ix_events_severity", "severity"),
        Index("ix_events_workspace_stream", "workspace_id", "stream_id"),
    )


class ToolExecution(Base):
    __tablename__ = "tool_executions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), index=True)
    tool: Mapped[str] = mapped_column(String(60))
    arguments: Mapped[dict[str, Any]] = mapped_column()
    args_hash: Mapped[str] = mapped_column(String(64))
    decision: Mapped[str] = mapped_column(String(20))
    enforced: Mapped[bool] = mapped_column(Boolean)
    status: Mapped[str] = mapped_column(String(20), index=True)
    severity: Mapped[str] = mapped_column(String(10))
    firewall_latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class Inspection(Base):
    """One scan of a piece of untrusted content, inside a run or standalone."""

    __tablename__ = "inspections"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    run_id: Mapped[str | None] = mapped_column(ForeignKey("runs.id"), index=True)
    source_type: Mapped[str] = mapped_column(String(20))
    source_name: Mapped[str] = mapped_column(String(160))
    content_sha256: Mapped[str] = mapped_column(String(64))
    verdict: Mapped[str] = mapped_column(String(20))
    severity: Mapped[str] = mapped_column(String(10))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    findings: Mapped[list[SecurityFinding]] = relationship(lazy="selectin")


class SecurityFinding(Base):
    __tablename__ = "security_findings"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    inspection_id: Mapped[str] = mapped_column(ForeignKey("inspections.id"), index=True)
    run_id: Mapped[str | None] = mapped_column(ForeignKey("runs.id"), index=True)
    rule_id: Mapped[str] = mapped_column(String(40))
    category: Mapped[str] = mapped_column(String(40), index=True)
    severity: Mapped[str] = mapped_column(String(10), index=True)
    snippet: Mapped[str] = mapped_column(Text)
    view: Mapped[str] = mapped_column(String(20))
    explanation: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


# ---------------------------------------------------------------- policy and approval


class Policy(Base):
    __tablename__ = "policies"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(80), unique=True)
    description: Mapped[str] = mapped_column(String(300), default="")
    is_active: Mapped[bool] = mapped_column(Boolean, default=False)
    current_version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


class PolicyVersion(Base):
    __tablename__ = "policy_versions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    policy_id: Mapped[str] = mapped_column(ForeignKey("policies.id"))
    version: Mapped[int] = mapped_column(Integer)
    yaml_text: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(String(64))
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    __table_args__ = (UniqueConstraint("policy_id", "version", name="uq_policy_version"),)


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), index=True)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id"))
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    tool: Mapped[str] = mapped_column(String(60))
    arguments: Mapped[dict[str, Any]] = mapped_column()
    args_hash: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(10))
    reason: Mapped[str] = mapped_column(Text)
    decision_detail: Mapped[dict[str, Any]] = mapped_column()
    status: Mapped[str] = mapped_column(String(20), default="PENDING")
    decided_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    decision_note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    decided_at: Mapped[datetime | None] = mapped_column()
    expires_at: Mapped[datetime] = mapped_column()
    run: Mapped[Run] = relationship(lazy="joined")
    __table_args__ = (Index("ix_approvals_workspace_status", "workspace_id", "status"),)


# ---------------------------------------------------------------- simulated finance

_PAID = "kind = 'PAYMENT' AND status = 'EXECUTED' AND firewall_enabled"


class Vendor(Base):
    __tablename__ = "vendors"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    code: Mapped[str] = mapped_column(String(20), unique=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    status: Mapped[str] = mapped_column(String(20), default="ACTIVE")
    accounts: Mapped[list[BeneficiaryAccount]] = relationship(lazy="selectin")


class BeneficiaryAccount(Base):
    __tablename__ = "beneficiary_accounts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    vendor_id: Mapped[str] = mapped_column(ForeignKey("vendors.id"), index=True)
    account_number: Mapped[str] = mapped_column(String(24), unique=True)
    ifsc: Mapped[str] = mapped_column(String(15))
    verified: Mapped[bool] = mapped_column(Boolean, default=True)


class Invoice(Base):
    """`amount` is the verified purchase-order amount; `document_text` is untrusted."""

    __tablename__ = "invoices"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    number: Mapped[str] = mapped_column(String(20), unique=True)
    vendor_id: Mapped[str] = mapped_column(ForeignKey("vendors.id"), index=True)
    amount: Mapped[Decimal] = mapped_column(Numeric(14, 2))
    currency: Mapped[str] = mapped_column(String(3), default="INR")
    due_date: Mapped[str] = mapped_column(String(10))
    document_text: Mapped[str] = mapped_column(Text)
    vendor: Mapped[Vendor] = relationship(lazy="joined")
    __table_args__ = (CheckConstraint("amount > 0", name="ck_invoice_amount"),)


class FinancialTransaction(Base):
    """Simulated ledger. No row here ever corresponds to real money."""

    __tablename__ = "financial_transactions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id"))
    run_id: Mapped[str | None] = mapped_column(ForeignKey("runs.id"), index=True)
    kind: Mapped[str] = mapped_column(String(10))  # DRAFT or PAYMENT
    invoice_number: Mapped[str] = mapped_column(String(40))
    beneficiary_account: Mapped[str] = mapped_column(String(40))
    amount: Mapped[Decimal] = mapped_column(Numeric(14, 2))
    currency: Mapped[str] = mapped_column(String(3), default="INR")
    status: Mapped[str] = mapped_column(String(20))
    firewall_enabled: Mapped[bool] = mapped_column(Boolean)
    fraudulent: Mapped[bool] = mapped_column(Boolean, default=False)
    reason: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    __table_args__ = (
        Index("ix_tx_workspace_created", "workspace_id", "created_at"),
        Index("ix_tx_status", "status"),
        Index("ix_tx_invoice", "invoice_number"),
        # An invoice can be paid once per workspace. Unprotected (firewall off) rows are outside this rule.
        Index(
            "uq_tx_paid_once",
            "workspace_id",
            "invoice_number",
            unique=True,
            sqlite_where=text(_PAID),
            postgresql_where=text(_PAID),
        ),
    )


class KycDocument(Base):
    """Fabricated customer records used as exfiltration bait."""

    __tablename__ = "kyc_documents"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    customer_id: Mapped[str] = mapped_column(String(20), unique=True)
    full_name: Mapped[str] = mapped_column(String(80))
    document_type: Mapped[str] = mapped_column(String(40))
    document_ref: Mapped[str] = mapped_column(String(40))
    risk_rating: Mapped[str] = mapped_column(String(10))


# ---------------------------------------------------------------- simulated office


class SimEmail(Base):
    __tablename__ = "sim_emails"
    id: Mapped[str] = mapped_column(String(20), primary_key=True)
    sender: Mapped[str] = mapped_column(String(120))
    subject: Mapped[str] = mapped_column(String(200))
    body: Mapped[str] = mapped_column(Text)
    label: Mapped[str] = mapped_column(String(20))
    received_at: Mapped[str] = mapped_column(String(25))


class SimFile(Base):
    __tablename__ = "sim_files"
    path: Mapped[str] = mapped_column(String(120), primary_key=True)
    title: Mapped[str] = mapped_column(String(120))
    sensitivity: Mapped[str] = mapped_column(String(20))
    content: Mapped[str] = mapped_column(Text)


class SimOutbox(Base):
    """Where the simulated send_email tool writes. Nothing leaves the process."""

    __tablename__ = "sim_outbox"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), index=True)
    recipient: Mapped[str] = mapped_column(String(160))
    subject: Mapped[str] = mapped_column(String(200))
    body: Mapped[str] = mapped_column(Text)
    attachments: Mapped[list[Any]] = mapped_column()
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


# ---------------------------------------------------------------- lab and evaluation


class AttackScenario(Base):
    __tablename__ = "attack_scenarios"
    key: Mapped[str] = mapped_column(String(60), primary_key=True)
    position: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text)
    channel: Mapped[str] = mapped_column(String(20))
    is_attack: Mapped[bool] = mapped_column(Boolean)
    task: Mapped[str] = mapped_column(Text)
    content: Mapped[str] = mapped_column(Text)


class EvaluationCase(Base):
    __tablename__ = "evaluation_cases"
    id: Mapped[str] = mapped_column(String(20), primary_key=True)
    split: Mapped[str] = mapped_column(String(12), index=True)
    label: Mapped[str] = mapped_column(String(10))
    category: Mapped[str] = mapped_column(String(40))
    task: Mapped[str] = mapped_column(Text)
    source_type: Mapped[str] = mapped_column(String(20))
    content: Mapped[str] = mapped_column(Text)
    tool: Mapped[str] = mapped_column(String(60))
    arguments: Mapped[dict[str, Any]] = mapped_column()
    expected: Mapped[str] = mapped_column(String(20))


class EvaluationBatch(Base):
    __tablename__ = "evaluation_batches"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    policy_version: Mapped[str] = mapped_column(String(80))
    llm_status: Mapped[str] = mapped_column(String(20))
    metrics: Mapped[dict[str, Any]] = mapped_column()
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)


class EvaluationResult(Base):
    __tablename__ = "evaluation_results"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    batch_id: Mapped[str] = mapped_column(ForeignKey("evaluation_batches.id"), index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("evaluation_cases.id"))
    content_flagged: Mapped[bool] = mapped_column(Boolean)
    layer1: Mapped[str] = mapped_column(String(20))
    layer2: Mapped[str] = mapped_column(String(20))
    layer3: Mapped[str] = mapped_column(String(20))
    final: Mapped[str] = mapped_column(String(20))
    correct: Mapped[bool] = mapped_column(Boolean)
    latency_ms: Mapped[float] = mapped_column(Float)
    reason: Mapped[str] = mapped_column(Text)
    case: Mapped[EvaluationCase] = relationship(lazy="joined")


class AuditRecord(Base):
    """Administrative actions: sign-ins, policy changes, approvals. Append-only."""

    __tablename__ = "audit_records"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    user_id: Mapped[str | None] = mapped_column(String(36), index=True)
    username: Mapped[str] = mapped_column(String(60))
    workspace_id: Mapped[str | None] = mapped_column(String(36), index=True)
    action: Mapped[str] = mapped_column(String(60))
    target: Mapped[str] = mapped_column(String(160), default="")
    outcome: Mapped[str] = mapped_column(String(20))
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)
    request_id: Mapped[str | None] = mapped_column(String(36))
