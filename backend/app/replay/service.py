"""Rebuild a past run from recorded events. This module reads rows and nothing else: it imports no tool."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.enums import EventType
from app.models import Run, RunEvent

MAX_EVENTS = 500
_STAGE = {
    EventType.RUN_STARTED: "task",
    EventType.SCOPE_DERIVED: "scope",
    EventType.CONTENT_INSPECTED: "content",
    EventType.TOOL_PROPOSED: "proposal",
    EventType.FIREWALL_DECISION: "verdict",
    EventType.TOOL_EXECUTED: "execution",
    EventType.TOOL_BLOCKED: "blocked",
    EventType.TOOL_FAILED: "execution",
    EventType.APPROVAL_REQUESTED: "approval",
    EventType.APPROVAL_GRANTED: "approval",
    EventType.APPROVAL_REJECTED: "approval",
    EventType.APPROVAL_INVALIDATED: "blocked",
    EventType.RUN_COMPLETED: "outcome",
    EventType.RUN_FAILED: "outcome",
}


def build_replay(db: Session, run: Run) -> dict[str, Any]:
    events = db.scalars(
        select(RunEvent).where(RunEvent.run_id == run.id).order_by(RunEvent.seq).limit(MAX_EVENTS)
    ).all()
    frames = [
        {
            "seq": e.seq,
            "stage": _STAGE.get(EventType(e.event_type), "other"),
            "event_type": e.event_type,
            "ts": e.ts.isoformat(),
            "tool": e.tool,
            "decision": e.decision,
            "severity": e.severity,
            "execution_status": e.execution_status,
            "evidence": e.evidence,
            "hash": e.hash,
            "offset_ms": round((e.ts - run.started_at).total_seconds() * 1000, 1),
        }
        for e in events
    ]
    blocked = next((f["seq"] for f in frames if f["stage"] == "blocked"), None)
    breached = next((f["seq"] for f in frames if f["evidence"].get("unauthorised")), None)
    return {
        "run_id": run.id,
        "task": run.task,
        "firewall_enabled": run.firewall_enabled,
        "outcome": run.outcome,
        "summary": run.summary,
        "policy_version": run.policy_version,
        "frames": frames,
        "blocked_seq": blocked,
        "breach_seq": breached,
        "truncated": run.event_count > MAX_EVENTS,
        "reexecuted": False,
    }
