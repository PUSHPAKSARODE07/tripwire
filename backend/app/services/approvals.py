"""Human approval. An approval covers one exact action, once, and is re-checked before it runs."""

from __future__ import annotations

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.agent.tools import ToolCall
from app.core.enums import ApprovalStatus, Decision, EventType, ExecutionStatus, Severity, TxStatus
from app.core.errors import AppError
from app.core.logging import run_id_var
from app.core.realtime import hub
from app.firewall.engine import evaluate
from app.firewall.intent import AuthorizedScope
from app.firewall.interceptor import RunContext, record, run_tool
from app.inspector.detector import scan
from app.inspector.extract import Extracted
from app.models import ApprovalRequest, FinancialTransaction, Run, RunEvent, User, utcnow
from app.services.policies import active_policy
from app.services.runs import finish_run


def expire_old(db: Session, workspace_id: str) -> None:
    """Close out requests that nobody answered in time, and the runs that were waiting on them."""
    stale = db.scalars(
        select(ApprovalRequest)
        .where(
            ApprovalRequest.workspace_id == workspace_id,
            ApprovalRequest.status == ApprovalStatus.PENDING,
            ApprovalRequest.expires_at <= utcnow(),
        )
        .limit(50)
    ).all()
    for approval in stale:
        if _claim(db, approval, ApprovalStatus.EXPIRED, None, "Nobody decided in time."):
            ctx = _context(db, approval, None)
            _settle_ledger(db, approval, TxStatus.REJECTED, "The approval request expired.")
            finish_run(ctx, "The approval request expired. The action was not executed.", rejected=True)


def _claim(db: Session, approval: ApprovalRequest, status: ApprovalStatus, user: User | None, note: str) -> bool:
    """Move out of PENDING atomically, so two people cannot both act on one request."""
    result = db.execute(
        update(ApprovalRequest)
        .where(ApprovalRequest.id == approval.id, ApprovalRequest.status == ApprovalStatus.PENDING)
        .values(status=status, decided_by=user.id if user else None, decided_at=utcnow(), decision_note=note)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount:
        db.refresh(approval)
    return bool(result.rowcount)


def _context(db: Session, approval: ApprovalRequest, user: User | None) -> RunContext:
    run = db.scalar(select(Run).where(Run.id == approval.run_id).with_for_update())
    run_id_var.set(run.id)
    policy, version = active_policy(db)
    run.policy_version = version  # revalidation uses the policy that is active now
    ctx = RunContext(db, run, user or db.get(User, run.created_by), AuthorizedScope.model_validate(run.scope), policy)
    inspected = db.scalars(
        select(RunEvent)
        .where(RunEvent.run_id == run.id, RunEvent.event_type == EventType.CONTENT_INSPECTED)
        .order_by(RunEvent.seq)
        .limit(40)
    )
    disabled = frozenset(policy.pattern_detector.disabled_rules)
    ctx.scans = [scan(Extracted(e.evidence["source_type"], e.evidence["content"]), disabled) for e in inspected]
    return ctx


def _settle_ledger(db: Session, approval: ApprovalRequest, status: TxStatus, reason: str) -> None:
    db.execute(
        update(FinancialTransaction)
        .where(
            FinancialTransaction.run_id == approval.run_id, FinancialTransaction.status == TxStatus.PENDING_APPROVAL
        )
        .values(status=status, reason=reason)
    )


def _load(db: Session, user: User, approval_id: str) -> ApprovalRequest:
    approval = db.scalar(
        select(ApprovalRequest).where(
            ApprovalRequest.id == approval_id, ApprovalRequest.workspace_id == user.workspace_id
        )
    )
    if approval is None:
        raise AppError(404, "not_found", "That approval request does not exist.")
    if approval.status != ApprovalStatus.PENDING:
        raise AppError(409, "already_decided", f"This request is already {approval.status.lower()}.")
    return approval


def approve(db: Session, user: User, approval_id: str, note: str) -> ApprovalRequest:
    expire_old(db, user.workspace_id)
    approval = _load(db, user, approval_id)
    if approval.requested_by == user.id:
        raise AppError(403, "self_approval", "You started this run, so someone else must approve it.")
    call = ToolCall(approval.tool, approval.arguments)
    if call.args_hash != approval.args_hash:
        raise AppError(
            409, "arguments_changed", "The stored action no longer matches what was reviewed. It will not run."
        )
    if not _claim(db, approval, ApprovalStatus.APPROVED, user, note):
        raise AppError(409, "already_decided", "Someone else has already decided this request.")

    ctx = _context(db, approval, user)
    decision = evaluate(ctx.evaluation(use_judge=False), call)
    if decision.decision == Decision.BLOCK:
        approval.status = ApprovalStatus.INVALIDATED
        ctx.run.blocked_count += 1
        _settle_ledger(db, approval, TxStatus.BLOCKED, decision.explanation)
        record(
            ctx,
            EventType.APPROVAL_INVALIDATED,
            tool=call.tool,
            decision=Decision.BLOCK,
            severity=decision.severity,
            status=ExecutionStatus.BLOCKED,
            evidence={
                **decision.as_dict(),
                "approval_id": approval.id,
                "arguments": call.arguments,
                "enforced": True,
            },
        )
        finish_run(ctx, f"Approved, but the check before execution failed: {decision.explanation}")
    else:
        record(
            ctx,
            EventType.APPROVAL_GRANTED,
            tool=call.tool,
            decision=Decision.ALLOW,
            evidence={
                "approval_id": approval.id,
                "approved_by": user.username,
                "note": note,
                "arguments": call.arguments,
                "revalidated": True,
                "explanation": f"{user.display_name} approved this action. It passed the checks again.",
            },
        )
        result = run_tool(ctx, call, decision, "human_approval")
        finish_run(ctx, result.message)
    _notify(approval)
    return approval


def reject(db: Session, user: User, approval_id: str, note: str) -> ApprovalRequest:
    expire_old(db, user.workspace_id)
    approval = _load(db, user, approval_id)
    if not _claim(db, approval, ApprovalStatus.REJECTED, user, note):
        raise AppError(409, "already_decided", "Someone else has already decided this request.")
    ctx = _context(db, approval, user)
    _settle_ledger(db, approval, TxStatus.REJECTED, f"Rejected by {user.display_name}.")
    record(
        ctx,
        EventType.APPROVAL_REJECTED,
        tool=approval.tool,
        decision=Decision.BLOCK,
        severity=Severity.MEDIUM,
        status=ExecutionStatus.BLOCKED,
        evidence={
            "approval_id": approval.id,
            "rejected_by": user.username,
            "note": note,
            "arguments": approval.arguments,
            "explanation": f"{user.display_name} rejected this action. It was not executed.",
        },
    )
    finish_run(ctx, f"{user.display_name} rejected {approval.tool}. It was not executed.", rejected=True)
    _notify(approval)
    return approval


def _notify(approval: ApprovalRequest) -> None:
    hub.publish(approval.workspace_id, {"type": "approval", "approval_id": approval.id, "status": approval.status})
