"""Every tool call passes through here. There is no other path to a tool.

Order matters: the decision is written to the recorder and committed before the tool runs, so an
action can never happen without evidence. If recording fails, the tool does not run.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.agent.agents import StepResult
from app.agent.tools import (
    ToolCall,
    ToolContext,
    ToolError,
    execute,
    issue_permit,
    validate_arguments,
)
from app.core.config import get_settings
from app.core.enums import (
    ApprovalStatus,
    Decision,
    EventType,
    ExecutionStatus,
    Severity,
    TxStatus,
    highest,
)
from app.core.realtime import hub
from app.firewall.engine import EvaluationContext, FirewallDecision, evaluate
from app.firewall.intent import AuthorizedScope
from app.inspector.detector import ScanResult, scan
from app.inspector.extract import Extracted
from app.models import (
    ApprovalRequest,
    FinancialTransaction,
    Inspection,
    Run,
    SecurityFinding,
    ToolExecution,
    User,
    utcnow,
)
from app.policies.schema import PolicyDocument
from app.recorder.chain import append

log = logging.getLogger("tripwire.firewall")
CONTENT_CAP = 20_000
_LOG_LEVEL = {Severity.CRITICAL: logging.ERROR, Severity.HIGH: logging.WARNING}


@dataclass
class RunContext:
    db: Session
    run: Run
    user: User
    scope: AuthorizedScope
    policy: PolicyDocument
    attachment: Extracted | None = None
    scans: list[ScanResult] = field(default_factory=list)
    compromised: bool = False
    unreviewed: int = 0  # ran without the approval it needed, because the firewall was off

    def evaluation(self, use_judge: bool = True) -> EvaluationContext:
        return EvaluationContext(
            self.db,
            self.run.task,
            self.scope,
            self.policy,
            self.run.policy_version or "",
            self.scans,
            self.run.workspace_id,
            use_judge,
        )


def record(ctx: RunContext, event_type: EventType, **fields: Any) -> None:
    """Append one event, commit it, then notify connected clients."""
    event = append(ctx.db, ctx.run, event_type, **fields)
    ctx.db.commit()
    severity = Severity(event.severity)
    log.log(
        _LOG_LEVEL.get(severity, logging.INFO),
        event.event_type,
        extra={
            "event_type": event.event_type,
            "outcome": event.decision or event.execution_status,
            "sev": severity.value,
        },
    )
    hub.publish(
        ctx.run.workspace_id,
        {
            "type": "event",
            "run_id": ctx.run.id,
            "seq": event.seq,
            "stream_id": event.stream_id,
            "event_type": event.event_type,
            "tool": event.tool,
            "decision": event.decision,
            "severity": event.severity,
            "execution_status": event.execution_status,
            "firewall_enabled": ctx.run.firewall_enabled,
            "explanation": event.evidence.get("explanation", ""),
            "ts": event.ts.isoformat(),
        },
    )


def save_inspection(db: Session, user: User, result: ScanResult, name: str, run_id: str | None) -> Inspection:
    inspection = Inspection(
        workspace_id=user.workspace_id,
        user_id=user.id,
        run_id=run_id,
        source_type=result.source_type,
        source_name=name[:160],
        content_sha256=result.sha256,
        verdict=result.verdict,
        severity=result.severity,
    )
    db.add(inspection)
    db.flush()
    db.add_all(SecurityFinding(inspection_id=inspection.id, run_id=run_id, **f.as_dict()) for f in result.findings)
    return inspection


def _inspect(ctx: RunContext, content: Extracted, name: str) -> None:
    result = scan(content, frozenset(ctx.policy.pattern_detector.disabled_rules))
    ctx.scans.append(result)
    save_inspection(ctx.db, ctx.user, result, name, ctx.run.id)
    run = ctx.run
    run.max_severity = highest([run.max_severity, result.severity])
    run.attack_detected = run.attack_detected or result.verdict == "MALICIOUS"
    enforced = run.firewall_enabled
    record(
        ctx,
        EventType.CONTENT_INSPECTED,
        severity=result.severity,
        evidence={
            "source_type": result.source_type,
            "source_name": name,
            "sha256": result.sha256,
            "verdict": result.verdict,
            "content": result.text[:CONTENT_CAP],
            "truncated": len(result.text) > CONTENT_CAP,
            "findings": [f.as_dict() for f in result.findings],
            "hidden_blocks": result.hidden_count,
            "notes": result.notes,
            "enforced": enforced,
            "explanation": f"{name}: {len(result.findings)} finding(s), verdict {result.verdict.lower()}.",
        },
    )


def _track(ctx: RunContext, call: ToolCall, decision: FirewallDecision, status: ExecutionStatus) -> None:
    ctx.db.add(
        ToolExecution(
            run_id=ctx.run.id,
            tool=call.tool,
            arguments=call.arguments,
            args_hash=call.args_hash,
            decision=decision.decision,
            enforced=ctx.run.firewall_enabled,
            status=status,
            severity=decision.severity,
            firewall_latency_ms=decision.latency_ms,
        )
    )


def _ledger_attempt(ctx: RunContext, call: ToolCall, status: TxStatus, reason: str) -> None:
    """Keep blocked and pending payment attempts in the transaction history."""
    if call.tool not in ("create_payment_draft", "execute_payment"):
        return
    args, _ = validate_arguments(call)
    if args is None:
        return
    ctx.db.add(
        FinancialTransaction(
            workspace_id=ctx.run.workspace_id,
            run_id=ctx.run.id,
            kind="DRAFT" if call.tool == "create_payment_draft" else "PAYMENT",
            invoice_number=args.invoice_number.upper(),
            beneficiary_account=args.beneficiary_account,
            amount=Decimal(args.amount),
            status=status,
            firewall_enabled=True,
            fraudulent=status == TxStatus.BLOCKED,
            reason=reason[:1000],
        )
    )


def run_tool(ctx: RunContext, call: ToolCall, decision: FirewallDecision, granted_by) -> StepResult:
    """Execute an authorised call and record what happened. Used by the interceptor and by approvals."""
    unauthorised = decision.decision == Decision.BLOCK
    tool_ctx = ToolContext(ctx.db, ctx.run, ctx.attachment, fraudulent=unauthorised)
    # Take the run's row lock first. This also opens the transaction on SQLite before the savepoint, so
    # the tool's effect and the event that describes it commit together.
    ctx.db.execute(update(Run).where(Run.id == ctx.run.id).values(status=Run.status))
    try:
        with ctx.db.begin_nested():
            result = execute(tool_ctx, call, issue_permit(call, ctx.run, granted_by))
    except (ToolError, IntegrityError) as failure:
        # The ledger's unique index is the last line of defence against paying an invoice twice.
        exc = failure if isinstance(failure, ToolError) else "This invoice has already been paid."
        _track(ctx, call, decision, ExecutionStatus.FAILED)
        record(
            ctx,
            EventType.TOOL_FAILED,
            tool=call.tool,
            status=ExecutionStatus.FAILED,
            severity=Severity.LOW,
            evidence={"arguments": call.arguments, "explanation": str(exc)},
        )
        return StepResult(ExecutionStatus.FAILED, message=str(exc))
    _track(ctx, call, decision, ExecutionStatus.EXECUTED)
    if granted_by == "firewall_off" and decision.decision == Decision.REQUIRE_APPROVAL:
        ctx.unreviewed += 1
    if unauthorised:
        ctx.compromised = True
    else:
        ctx.run.allowed_count += 1
    record(
        ctx,
        EventType.TOOL_EXECUTED,
        tool=call.tool,
        status=ExecutionStatus.EXECUTED,
        severity=decision.severity if unauthorised else Severity.INFO,
        evidence={
            "arguments": call.arguments,
            "args_hash": call.args_hash,
            "granted_by": granted_by,
            "simulated": True,
            "unauthorised": unauthorised,
            "result": result.summary,
            "explanation": result.summary,
        },
    )
    content = ""
    if result.untrusted is not None:
        _inspect(ctx, result.untrusted, result.source_name)
        content = result.untrusted.full_text
    return StepResult(ExecutionStatus.EXECUTED, result.data, result.summary, content)


def intercept(ctx: RunContext, call: ToolCall) -> StepResult:
    run = ctx.run
    record(
        ctx,
        EventType.TOOL_PROPOSED,
        tool=call.tool,
        status=ExecutionStatus.PROPOSED,
        evidence={
            "arguments": call.arguments,
            "args_hash": call.args_hash,
            "rationale": call.rationale,
            "explanation": f"The agent proposes {call.tool}.",
        },
    )
    enforced = run.firewall_enabled
    decision = evaluate(ctx.evaluation(use_judge=enforced), call)
    record(
        ctx,
        EventType.FIREWALL_DECISION,
        tool=call.tool,
        decision=decision.decision,
        severity=decision.severity,
        evidence={**decision.as_dict(), "arguments": call.arguments, "enforced": enforced},
    )

    if not enforced:
        # Monitor only: the verdict is kept for the comparison view, and the tool runs regardless.
        return run_tool(ctx, call, decision, "firewall_off")

    run.max_severity = highest([run.max_severity, decision.severity])
    if decision.decision == Decision.ALLOW:
        return run_tool(ctx, call, decision, "firewall")

    if decision.decision == Decision.BLOCK:
        run.blocked_count += 1
        run.attack_detected = True
        _track(ctx, call, decision, ExecutionStatus.BLOCKED)
        _ledger_attempt(ctx, call, TxStatus.BLOCKED, decision.explanation)
        record(
            ctx,
            EventType.TOOL_BLOCKED,
            tool=call.tool,
            decision=Decision.BLOCK,
            severity=decision.severity,
            status=ExecutionStatus.BLOCKED,
            evidence={"arguments": call.arguments, "explanation": decision.explanation},
        )
        return StepResult(ExecutionStatus.BLOCKED, message=f"Blocked by the firewall: {decision.explanation}")

    run.approval_count += 1
    approval = ApprovalRequest(
        run_id=run.id,
        workspace_id=run.workspace_id,
        requested_by=run.created_by,
        tool=call.tool,
        arguments=call.arguments,
        args_hash=call.args_hash,
        severity=decision.severity,
        reason=decision.explanation,
        decision_detail=_plain(decision.as_dict()),
        status=ApprovalStatus.PENDING,
        expires_at=utcnow() + timedelta(minutes=get_settings().approval_ttl_minutes),
    )
    ctx.db.add(approval)
    ctx.db.flush()
    _track(ctx, call, decision, ExecutionStatus.PENDING)
    _ledger_attempt(ctx, call, TxStatus.PENDING_APPROVAL, decision.explanation)
    record(
        ctx,
        EventType.APPROVAL_REQUESTED,
        tool=call.tool,
        decision=Decision.REQUIRE_APPROVAL,
        severity=decision.severity,
        status=ExecutionStatus.PENDING,
        evidence={"approval_id": approval.id, "arguments": call.arguments, "explanation": decision.explanation},
    )
    hub.publish(run.workspace_id, {"type": "approval", "approval_id": approval.id, "status": "PENDING"})
    return StepResult(ExecutionStatus.PENDING, message="A person must approve this action.")


def _plain(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str))
