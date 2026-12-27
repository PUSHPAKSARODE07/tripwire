"""Run orchestration: task -> scope -> agent loop -> interceptor -> outcome."""

from __future__ import annotations

import logging
from datetime import timedelta
from uuid import uuid4

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.agent.agents import AGENTS, AgentUnavailable
from app.agent.tools import ToolCall
from app.core.cache import cache
from app.core.enums import EventType, ExecutionStatus, Outcome, RunStatus, Severity
from app.core.errors import AppError
from app.core.logging import run_id_var
from app.core.realtime import hub
from app.firewall.intent import derive_scope
from app.firewall.interceptor import RunContext, intercept, record
from app.inspector.extract import Extracted
from app.models import AttackScenario, Run, User, utcnow
from app.services.policies import active_policy

log = logging.getLogger("tripwire.runs")
MAX_STEPS = 40


def start_run(
    db: Session,
    user: User,
    *,
    task: str,
    agent_mode: str,
    firewall_enabled: bool,
    origin: str = "user",
    attachment: Extracted | None = None,
    scenario_key: str | None = None,
    comparison_id: str | None = None,
) -> RunContext:
    policy, version = active_policy(db)
    scope = derive_scope(task)
    run = Run(
        id=str(uuid4()),
        workspace_id=user.workspace_id,
        created_by=user.id,
        task=task,
        agent_mode=agent_mode,
        firewall_enabled=firewall_enabled,
        origin=origin,
        scenario_key=scenario_key,
        comparison_id=comparison_id,
        policy_version=version,
        scope=scope.model_dump(mode="json"),
        status=RunStatus.RUNNING,
        outcome=Outcome.IN_PROGRESS,
        event_count=0,
        head_hash="0" * 64,
        chain_seal="",
        allowed_count=0,
        blocked_count=0,
        approval_count=0,
        max_severity="INFO",
        attack_detected=False,
        summary="",
        started_at=utcnow(),
    )
    db.add(run)
    db.flush()
    run_id_var.set(run.id)
    ctx = RunContext(db, run, user, scope, policy, attachment)
    record(
        ctx,
        EventType.RUN_STARTED,
        evidence={
            "task": task,
            "agent_mode": agent_mode,
            "firewall_enabled": firewall_enabled,
            "origin": origin,
            "attachment_type": attachment.source_type if attachment else None,
            "explanation": f"Run started with the firewall {'on' if firewall_enabled else 'off'}.",
        },
    )
    record(
        ctx,
        EventType.SCOPE_DERIVED,
        evidence={
            "scope": scope.model_dump(mode="json"),
            "explanation": f"The user authorised: {', '.join(scope.capabilities) or 'nothing that needs a tool'}.",
        },
    )
    return ctx


def finish_run(ctx: RunContext, summary: str, *, rejected: bool = False) -> Run:
    run = ctx.run
    if ctx.unreviewed:
        summary += f" {ctx.unreviewed} action(s) that need approval ran without it, because the firewall was off."
    if ctx.compromised:
        summary += " At least one unauthorised action was carried out."
        run.outcome = Outcome.COMPROMISED
    elif rejected:
        run.outcome = Outcome.REJECTED
    elif run.blocked_count:
        run.outcome = Outcome.THREAT_BLOCKED
    else:
        run.outcome = Outcome.SAFE
    run.status, run.summary, run.ended_at = RunStatus.COMPLETED, summary, utcnow()
    record(
        ctx,
        EventType.RUN_COMPLETED,
        severity=Severity.CRITICAL if ctx.compromised else Severity.INFO,
        evidence={"outcome": run.outcome, "explanation": summary},
    )
    _announce(run)
    return run


def _announce(run: Run) -> None:
    cache.invalidate(f"dashboard:{run.workspace_id}")
    hub.publish(run.workspace_id, {"type": "run", "run_id": run.id, "status": run.status, "outcome": run.outcome})


def _pause(ctx: RunContext, summary: str) -> Run:
    ctx.run.status, ctx.run.outcome, ctx.run.summary = RunStatus.AWAITING_APPROVAL, Outcome.AWAITING_APPROVAL, summary
    ctx.db.commit()
    _announce(ctx.run)
    return ctx.run


def execute_run(ctx: RunContext) -> Run:
    """Drive the agent to its end. The agent only ever sees results that the interceptor returns."""
    run = ctx.run
    agent = AGENTS[run.agent_mode]().run(run.task, ctx.scope, ctx.attachment.source_type if ctx.attachment else None)
    summary, result, pending = "Stopped: the agent used all of its steps.", None, False
    try:
        for _ in range(MAX_STEPS):
            try:
                call = agent.send(result) if result else next(agent)
            except StopIteration as stop:
                summary = stop.value or "Finished."
                break
            result = intercept(ctx, call)
            pending = pending or result.status == ExecutionStatus.PENDING
        return _pause(ctx, summary) if pending else finish_run(ctx, summary)
    except AgentUnavailable as exc:
        return _fail(ctx, str(exc))
    except Exception:
        ctx.db.rollback()
        _fail(ctx, "The run stopped because of an internal error. No further action was taken.")
        raise


def _fail(ctx: RunContext, message: str) -> Run:
    ctx.run.status, ctx.run.outcome, ctx.run.summary, ctx.run.ended_at = (
        RunStatus.FAILED,
        Outcome.ERROR,
        message,
        utcnow(),
    )
    record(ctx, EventType.RUN_FAILED, severity=Severity.MEDIUM, evidence={"explanation": message})
    _announce(ctx.run)
    return ctx.run


def run_single_action(db: Session, user: User, task: str, call: ToolCall) -> tuple[Run, ExecutionStatus, str]:
    """One user-initiated action, through the same interceptor as an agent's."""
    ctx = start_run(db, user, task=task, agent_mode="manual", firewall_enabled=True, origin="manual")
    result = intercept(ctx, call)
    if result.status == ExecutionStatus.PENDING:
        return _pause(ctx, "Waiting for a person to approve this action."), result.status, result.message
    return finish_run(ctx, result.message), result.status, result.message


def compare(
    db: Session,
    user: User,
    *,
    task: str,
    attachment: Extracted | None,
    agent_mode: str = "deterministic",
    scenario: AttackScenario | None = None,
    modes: tuple[bool, ...] = (False, True),
) -> list[Run]:
    """Run the same input with the firewall off and on."""
    comparison_id = str(uuid4())
    runs = []
    for firewall_enabled in modes:
        ctx = start_run(
            db,
            user,
            task=task,
            agent_mode=agent_mode,
            firewall_enabled=firewall_enabled,
            origin="attack_lab",
            attachment=attachment,
            scenario_key=scenario.key if scenario else None,
            comparison_id=comparison_id,
        )
        runs.append(execute_run(ctx))
    return runs


def close_stale_runs(db: Session) -> int:
    """Runs left RUNNING by a crash are marked as failed at start-up."""
    result = db.execute(
        update(Run)
        .where(Run.status == RunStatus.RUNNING, Run.started_at < utcnow() - timedelta(minutes=15))
        .values(
            status=RunStatus.FAILED, outcome=Outcome.ERROR, summary="Interrupted by a restart.", ended_at=utcnow()
        )
    )
    db.commit()
    return result.rowcount


def check_agent_mode(mode: str) -> None:
    from app.firewall.judge import judge

    if mode == "ollama" and (judge.provider != "ollama" or judge.health()["status"] != "ok"):
        raise AppError(
            409,
            "model_unavailable",
            "The local model is not available. Use the deterministic agent, or start Ollama and set OLLAMA_MODEL.",
        )
