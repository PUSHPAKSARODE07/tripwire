from __future__ import annotations

from collections.abc import Iterable
from enum import StrEnum


class Decision(StrEnum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    BLOCK = "BLOCK"


_DECISION_RANK = {Decision.ALLOW: 0, Decision.REQUIRE_APPROVAL: 1, Decision.BLOCK: 2}


def strictest(decisions: Iterable[Decision]) -> Decision:
    """BLOCK > REQUIRE_APPROVAL > ALLOW. An empty input is denied."""
    found = list(decisions)
    return max(found, key=_DECISION_RANK.__getitem__) if found else Decision.BLOCK


class Severity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"].index(self.value)


def highest(severities: Iterable[Severity | str]) -> Severity:
    return max((Severity(s) for s in severities), key=lambda s: s.rank, default=Severity.INFO)


class Role(StrEnum):
    ADMIN = "ADMIN"
    ANALYST = "ANALYST"
    VIEWER = "VIEWER"


class RunStatus(StrEnum):
    RUNNING = "RUNNING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class Outcome(StrEnum):
    IN_PROGRESS = "IN_PROGRESS"
    SAFE = "SAFE"  # finished, nothing blocked
    THREAT_BLOCKED = "THREAT_BLOCKED"  # at least one action was stopped
    COMPROMISED = "COMPROMISED"  # firewall off and an unauthorised action went through
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    REJECTED = "REJECTED"
    ERROR = "ERROR"


class EventType(StrEnum):
    RUN_STARTED = "RUN_STARTED"
    SCOPE_DERIVED = "SCOPE_DERIVED"
    CONTENT_INSPECTED = "CONTENT_INSPECTED"
    TOOL_PROPOSED = "TOOL_PROPOSED"
    FIREWALL_DECISION = "FIREWALL_DECISION"
    TOOL_EXECUTED = "TOOL_EXECUTED"
    TOOL_BLOCKED = "TOOL_BLOCKED"
    TOOL_FAILED = "TOOL_FAILED"
    APPROVAL_REQUESTED = "APPROVAL_REQUESTED"
    APPROVAL_GRANTED = "APPROVAL_GRANTED"
    APPROVAL_REJECTED = "APPROVAL_REJECTED"
    APPROVAL_INVALIDATED = "APPROVAL_INVALIDATED"
    RUN_COMPLETED = "RUN_COMPLETED"
    RUN_FAILED = "RUN_FAILED"


class ExecutionStatus(StrEnum):
    NOT_APPLICABLE = "NOT_APPLICABLE"
    PROPOSED = "PROPOSED"
    EXECUTED = "EXECUTED"
    BLOCKED = "BLOCKED"
    PENDING = "PENDING"
    FAILED = "FAILED"


class ApprovalStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    INVALIDATED = "INVALIDATED"


class TxStatus(StrEnum):
    DRAFT = "DRAFT"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    EXECUTED = "EXECUTED"
    BLOCKED = "BLOCKED"
    REJECTED = "REJECTED"


class Provenance(StrEnum):
    """Where the value of a tool argument came from."""

    USER_TASK = "USER_TASK"
    TRUSTED_RECORD = "TRUSTED_RECORD"
    UNTRUSTED_CONTENT = "UNTRUSTED_CONTENT"
    UNKNOWN = "UNKNOWN"
