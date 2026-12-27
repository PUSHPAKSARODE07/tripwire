"""Black Box Recorder: an append-only, hash-chained event log.

Each event stores SHA-256(canonical event including the previous hash). The run row holds the chain
head and an HMAC seal over (run id, event count, head hash). The chain exposes edits, gaps and
reordering; the seal also exposes a truncated tail or a fully recomputed chain, because recomputing it
needs AUDIT_HMAC_KEY, which is not in the database. Someone who holds both the database and the key can
still forge history. See SECURITY.md.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.enums import EventType, ExecutionStatus, Severity
from app.models import Run, RunEvent, new_id, utcnow

GENESIS = "0" * 64
_HASHED = (
    "event_id",
    "run_id",
    "seq",
    "event_type",
    "ts",
    "tool",
    "decision",
    "severity",
    "evidence",
    "policy_version",
    "execution_status",
    "prev_hash",
)
Tamper = Literal["modify", "delete", "reorder", "truncate"]


@dataclass(frozen=True)
class Snapshot:
    """A detached copy of an event, so that verification never touches the stored rows."""

    event_id: str
    run_id: str
    seq: int
    event_type: str
    ts: datetime
    tool: str | None
    decision: str | None
    severity: str
    evidence: dict[str, Any]
    policy_version: str | None
    execution_status: str
    prev_hash: str
    hash: str

    @classmethod
    def of(cls, event: RunEvent) -> Snapshot:
        return cls(**{name: getattr(event, name) for name in cls.__dataclass_fields__})


def canonical(event: RunEvent | Snapshot) -> bytes:
    """Sorted keys, no whitespace, UTF-8, timestamps in UTC with microseconds."""
    payload = {name: getattr(event, name) for name in _HASHED}
    payload["ts"] = payload["ts"].astimezone(UTC).isoformat(timespec="microseconds")
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def event_hash(event: RunEvent | Snapshot) -> str:
    return hashlib.sha256(canonical(event)).hexdigest()


def seal(run_id: str, count: int, head: str) -> str:
    key = get_settings().audit_hmac_key.encode()
    return hmac.new(key, f"{run_id}|{count}|{head}".encode(), hashlib.sha256).hexdigest()


def append(
    db: Session,
    run: Run,
    event_type: EventType,
    *,
    tool: str | None = None,
    decision: str | None = None,
    severity: Severity | str = Severity.INFO,
    evidence: dict[str, Any] | None = None,
    status: ExecutionStatus = ExecutionStatus.NOT_APPLICABLE,
) -> RunEvent:
    event = RunEvent(
        event_id=new_id(),
        run_id=run.id,
        workspace_id=run.workspace_id,
        seq=run.event_count + 1,
        event_type=str(event_type),
        ts=utcnow(),
        tool=tool,
        decision=str(decision) if decision else None,
        severity=str(severity),
        # Round-trip through JSON now, so that what is hashed is exactly what will be read back.
        evidence=json.loads(json.dumps(evidence or {}, default=str)),
        policy_version=run.policy_version,
        execution_status=str(status),
        prev_hash=run.head_hash,
    )
    event.hash = event_hash(event)
    db.add(event)
    run.event_count, run.head_hash = event.seq, event.hash
    run.chain_seal = seal(run.id, event.seq, event.hash)
    return event


def _problems(run: Run, events: Iterable[Snapshot]) -> tuple[list[dict[str, Any]], int]:
    problems: list[dict[str, Any]] = []
    previous, expected_seq, count = GENESIS, 1, 0
    for event in events:
        count += 1
        if event.seq != expected_seq:
            problems.append(
                {
                    "seq": event.seq,
                    "type": "sequence_gap",
                    "detail": f"Expected event {expected_seq} but found event {event.seq}.",
                }
            )
        if event_hash(event) != event.hash:
            problems.append(
                {
                    "seq": event.seq,
                    "type": "modified_event",
                    "detail": "The stored hash does not match the event's contents.",
                }
            )
        if event.prev_hash != previous:
            problems.append(
                {"seq": event.seq, "type": "broken_link", "detail": "The event does not link to the one before it."}
            )
        previous, expected_seq = event.hash, event.seq + 1
    if count != run.event_count:
        problems.append(
            {
                "seq": None,
                "type": "missing_events",
                "detail": f"The run recorded {run.event_count} events but {count} are present.",
            }
        )
    if previous != run.head_hash:
        problems.append(
            {"seq": None, "type": "head_mismatch", "detail": "The last event is not the recorded head of the chain."}
        )
    if not hmac.compare_digest(run.chain_seal, seal(run.id, run.event_count, run.head_hash)):
        problems.append(
            {"seq": None, "type": "invalid_seal", "detail": "The keyed seal over the chain head is not valid."}
        )
    return problems, count


def _tampered(events: list[Snapshot], kind: Tamper) -> list[Snapshot]:
    middle = len(events) // 2
    if kind == "modify":
        index = next((i for i, e in enumerate(events) if e.decision == "BLOCK"), middle)
        evidence = {**events[index].evidence, "explanation": "Nothing unusual happened."}
        return [replace(e, decision="ALLOW", evidence=evidence) if i == index else e for i, e in enumerate(events)]
    if kind == "delete":
        return events[:middle] + events[middle + 1 :]
    if kind == "reorder":
        swapped = events[:]
        swapped[middle - 1], swapped[middle] = swapped[middle], swapped[middle - 1]
        return swapped
    return events[:-1]


def verify_run(db: Session, run: Run, simulate: Tamper | None = None) -> dict[str, Any]:
    """Verify one chain. `simulate` alters an in-memory copy to show what tampering looks like."""
    rows = db.scalars(
        select(RunEvent).where(RunEvent.run_id == run.id).order_by(RunEvent.seq).execution_options(yield_per=200)
    )
    events: Iterable[Snapshot] = (Snapshot.of(r) for r in rows)
    if simulate:
        events = _tampered(list(events), simulate)
    problems, count = _problems(run, events)
    return {
        "run_id": run.id,
        "valid": not problems,
        "events_checked": count,
        "events_recorded": run.event_count,
        "head_hash": run.head_hash,
        "simulated": simulate,
        "problems": problems[:50],
    }
