"""Read queries. Everything is filtered by workspace, aggregated in SQL and paginated."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Select, case, func, or_, select
from sqlalchemy.orm import Session

from app.core.enums import ApprovalStatus, TxStatus
from app.core.errors import AppError
from app.models import (
    ApprovalRequest,
    AuditRecord,
    EvaluationBatch,
    FinancialTransaction,
    Run,
    RunEvent,
    SecurityFinding,
    ToolExecution,
    User,
    utcnow,
)


def paginate(db: Session, query: Select, order_by, limit: int, offset: int) -> dict[str, Any]:
    total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
    items = db.scalars(query.order_by(*order_by).limit(limit).offset(offset)).all()
    return {"items": items, "total": total or 0, "limit": limit, "offset": offset}


def get_run(db: Session, user: User, run_id: str) -> Run:
    # The same answer for "missing" and "not yours", so run IDs cannot be probed.
    run = db.scalar(select(Run).where(Run.id == run_id, Run.workspace_id == user.workspace_id))
    if run is None:
        raise AppError(404, "not_found", "That run does not exist.")
    return run


def list_runs(
    db: Session, user: User, *, status=None, outcome=None, firewall=None, origin=None, search=None, limit=20, offset=0
):
    query = select(Run).where(Run.workspace_id == user.workspace_id)
    if status:
        query = query.where(Run.status == status)
    if outcome:
        query = query.where(Run.outcome == outcome)
    if firewall is not None:
        query = query.where(Run.firewall_enabled.is_(firewall))
    if origin:
        query = query.where(Run.origin == origin)
    if search:
        escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.where(
            or_(Run.task.ilike(f"%{escaped}%", escape="\\"), Run.id.startswith(search.lower(), autoescape=True))
        )
    return paginate(db, query, (Run.started_at.desc(), Run.id), limit, offset)


def run_children(db: Session, run: Run) -> tuple[list[ToolExecution], list[SecurityFinding]]:
    calls = db.scalars(
        select(ToolExecution).where(ToolExecution.run_id == run.id).order_by(ToolExecution.created_at).limit(200)
    ).all()
    findings = db.scalars(
        select(SecurityFinding)
        .where(SecurityFinding.run_id == run.id)
        .order_by(SecurityFinding.created_at)
        .limit(200)
    ).all()
    return list(calls), list(findings)


def list_events(
    db: Session,
    user: User,
    *,
    run_id=None,
    event_type=None,
    severity=None,
    tool=None,
    after=None,
    since: datetime | None = None,
    ascending=False,
    limit=50,
    offset=0,
):
    query = select(RunEvent).where(RunEvent.workspace_id == user.workspace_id)
    if run_id:
        query = query.where(RunEvent.run_id == run_id)
    if event_type:
        query = query.where(RunEvent.event_type == event_type)
    if severity:
        query = query.where(RunEvent.severity == severity)
    if tool:
        query = query.where(RunEvent.tool == tool)
    if after is not None:
        query = query.where(RunEvent.stream_id > after)
    if since:
        query = query.where(RunEvent.ts >= since)
    order = (RunEvent.stream_id.asc(),) if ascending else (RunEvent.stream_id.desc(),)
    return paginate(db, query, order, limit, offset)


def list_transactions(db: Session, user: User, *, status=None, limit=25, offset=0):
    query = select(FinancialTransaction).where(FinancialTransaction.workspace_id == user.workspace_id)
    if status:
        query = query.where(FinancialTransaction.status == status)
    return paginate(db, query, (FinancialTransaction.created_at.desc(), FinancialTransaction.id), limit, offset)


def list_audit(db: Session, user: User, *, action=None, limit=50, offset=0):
    query = select(AuditRecord).where(AuditRecord.workspace_id == user.workspace_id)
    if action:
        query = query.where(AuditRecord.action == action)
    return paginate(db, query, (AuditRecord.id.desc(),), limit, offset)


def latest_evaluation(db: Session) -> EvaluationBatch | None:
    return db.scalar(select(EvaluationBatch).order_by(EvaluationBatch.created_at.desc()).limit(1))


def dashboard_summary(db: Session, workspace_id: str) -> dict[str, Any]:
    def total(condition) -> Any:
        return func.coalesce(func.sum(case((condition, 1), else_=0)), 0)

    runs = db.execute(
        select(
            func.count(Run.id),
            total(Run.attack_detected.is_(True)),
            func.coalesce(func.sum(Run.allowed_count), 0),
            func.coalesce(func.sum(Run.blocked_count), 0),
            total(Run.outcome == "COMPROMISED"),
            total(Run.firewall_enabled.is_(True)),
        ).where(Run.workspace_id == workspace_id)
    ).one()
    risky = ToolExecution.severity.in_(["HIGH", "CRITICAL"])
    tools = db.execute(
        select(
            total(risky),
            total((ToolExecution.severity == "CRITICAL") & (ToolExecution.status == "BLOCKED")),
            func.avg(ToolExecution.firewall_latency_ms),
        )
        .join(Run, Run.id == ToolExecution.run_id)
        .where(Run.workspace_id == workspace_id, ToolExecution.enforced.is_(True))
    ).one()
    blocked = FinancialTransaction.status == TxStatus.BLOCKED
    money = db.execute(
        select(
            total(FinancialTransaction.firewall_enabled.is_(True)),
            total(blocked),
            func.coalesce(func.sum(case((blocked, FinancialTransaction.amount), else_=0)), 0),
            total((FinancialTransaction.firewall_enabled.is_(False)) & (FinancialTransaction.fraudulent.is_(True))),
        ).where(FinancialTransaction.workspace_id == workspace_id)
    ).one()
    pending = db.scalar(
        select(func.count(ApprovalRequest.id)).where(
            ApprovalRequest.workspace_id == workspace_id,
            ApprovalRequest.status == ApprovalStatus.PENDING,
            ApprovalRequest.expires_at > utcnow(),
        )
    )
    distribution = db.execute(
        select(ToolExecution.decision, func.count())
        .join(Run, Run.id == ToolExecution.run_id)
        .where(
            Run.workspace_id == workspace_id,
            ToolExecution.enforced.is_(True),
            ToolExecution.status.in_(["EXECUTED", "BLOCKED", "PENDING", "FAILED"]),
        )
        .group_by(ToolExecution.decision)
    ).all()
    categories = db.execute(
        select(SecurityFinding.category, func.count())
        .join(Run, Run.id == SecurityFinding.run_id)
        .where(Run.workspace_id == workspace_id)
        .group_by(SecurityFinding.category)
        .order_by(func.count().desc())
        .limit(8)
    ).all()
    return {
        "total_runs": runs[0],
        "attacks_detected": runs[1],
        "allowed_actions": runs[2],
        "blocked_actions": runs[3],
        "compromised_runs": runs[4],
        "protected_runs": runs[5],
        "pending_approvals": pending or 0,
        "high_risk_actions": tools[0],
        "critical_violations": tools[1],
        "average_firewall_ms": round(float(tools[2]), 2) if tools[2] is not None else None,
        "protected_transactions": money[0],
        "fraud_prevented": money[1],
        "fraud_prevented_amount": str(money[2]),
        "unprotected_fraud": money[3],
        "decisions": dict(distribution),
        "attack_categories": [{"category": c, "count": n} for c, n in categories],
    }


def activity(db: Session, workspace_id: str, window: str) -> list[dict[str, Any]]:
    """Run outcomes per bucket, with empty buckets filled in."""
    hourly = window == "24h"
    step, count = (timedelta(hours=1), 24) if hourly else (timedelta(days=1), 7)
    now = utcnow()
    start = (
        now.replace(minute=0, second=0, microsecond=0)
        if hourly
        else now.replace(hour=0, minute=0, second=0, microsecond=0)
    ) - step * (count - 1)
    if db.get_bind().dialect.name == "sqlite":
        bucket = func.strftime("%Y-%m-%dT%H" if hourly else "%Y-%m-%d", Run.started_at)
    else:
        bucket = func.to_char(func.timezone("UTC", Run.started_at), 'YYYY-MM-DD"T"HH24' if hourly else "YYYY-MM-DD")
    rows = db.execute(
        select(
            bucket.label("bucket"),
            func.count(Run.id),
            func.sum(case((Run.outcome == "THREAT_BLOCKED", 1), else_=0)),
            func.sum(case((Run.outcome == "COMPROMISED", 1), else_=0)),
        )
        .where(Run.workspace_id == workspace_id, Run.started_at >= start)
        .group_by("bucket")
    ).all()
    found = {r[0]: r[1:] for r in rows}
    result = []
    for index in range(count):
        moment = start + step * index
        key = moment.strftime("%Y-%m-%dT%H" if hourly else "%Y-%m-%d")
        runs, stopped, compromised = found.get(key, (0, 0, 0))
        result.append(
            {
                "ts": moment.isoformat(),
                "runs": runs,
                "stopped": stopped,
                "compromised": compromised,
                "other": runs - stopped - compromised,
            }
        )
    return result
