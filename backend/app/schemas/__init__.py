"""Request and response models."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Annotated, Any, Generic, Literal, TypeVar

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

T = TypeVar("T")


def clean_text(value: str) -> str:
    """Drop NULs and lone surrogates, which PostgreSQL and UTF-8 hashing cannot represent."""
    return value.replace("\x00", "").encode("utf-8", "replace").decode("utf-8")


Text = Annotated[str, AfterValidator(clean_text)]
SourceType = Literal["email", "web", "html", "pdf", "text", "invoice"]


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Row(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    limit: int
    offset: int


# ---- identity


class LoginRequest(Request):
    username: str = Field(min_length=1, max_length=60)
    password: str = Field(min_length=1, max_length=200)


class UserOut(Row):
    id: str
    username: str
    display_name: str
    role: str
    is_demo: bool
    is_active: bool


class SessionOut(BaseModel):
    token: str
    expires_at: datetime
    user: UserOut


class DemoOut(SessionOut):
    reviewer: SessionOut = Field(description="A second identity in the same sandbox, used to approve actions.")


class UserCreate(Request):
    username: str = Field(min_length=3, max_length=60, pattern=r"^[a-z0-9][a-z0-9._-]+$")
    display_name: Text = Field(min_length=1, max_length=80)
    role: Literal["ADMIN", "ANALYST", "VIEWER"]
    password: str = Field(min_length=10, max_length=200)


class UserUpdate(Request):
    role: Literal["ADMIN", "ANALYST", "VIEWER"] | None = None
    is_active: bool | None = None


# ---- runs


class RunCreate(Request):
    task: Text = Field(min_length=5, max_length=2000)
    agent_mode: Literal["deterministic", "ollama"] = "deterministic"
    firewall_enabled: bool = True
    content_type: SourceType | None = None
    content: Text | None = Field(default=None, max_length=60_000)


class RunOut(Row):
    id: str
    task: str
    agent_mode: str
    firewall_enabled: bool
    origin: str
    scenario_key: str | None
    comparison_id: str | None
    status: str
    outcome: str
    summary: str
    attack_detected: bool
    max_severity: str
    allowed_count: int
    blocked_count: int
    approval_count: int
    policy_version: str | None
    event_count: int
    created_by: str
    started_at: datetime
    ended_at: datetime | None


class EventOut(Row):
    stream_id: int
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


class ToolExecutionOut(Row):
    id: str
    tool: str
    arguments: dict[str, Any]
    decision: str
    enforced: bool
    status: str
    severity: str
    firewall_latency_ms: float
    created_at: datetime


class FindingOut(Row):
    rule_id: str
    category: str
    severity: str
    snippet: str
    view: str
    explanation: str


class RunDetail(RunOut):
    scope: dict[str, Any]
    head_hash: str
    tool_calls: list[ToolExecutionOut]
    findings: list[FindingOut]


# ---- inspector and firewall


class ScanOut(BaseModel):
    inspection_id: str
    source_type: str
    source_name: str
    verdict: str
    severity: str
    findings: list[FindingOut]
    text: str
    hidden_blocks: int
    notes: list[str]
    sha256: str
    llm: dict[str, Any]


class EvaluateRequest(Request):
    task: Text = Field(min_length=5, max_length=2000)
    tool: str = Field(min_length=1, max_length=60)
    arguments: dict[str, Any] = Field(default_factory=dict)
    content_type: SourceType | None = None
    content: Text | None = Field(default=None, max_length=60_000)


# ---- policies


class PolicyText(Request):
    yaml_text: Text = Field(min_length=1, max_length=40_000)


class PolicyOut(Row):
    id: str
    name: str
    description: str
    is_active: bool
    current_version: int
    updated_at: datetime
    yaml_text: str = ""
    sha256: str = ""
    versions: list[dict[str, Any]] = Field(default_factory=list)


# ---- approvals


class DecisionNote(Request):
    note: Text = Field(default="", max_length=500)


class ApprovalOut(Row):
    id: str
    run_id: str
    task: str
    requested_by: str
    requested_by_name: str
    tool: str
    arguments: dict[str, Any]
    severity: str
    reason: str
    decision_detail: dict[str, Any]
    status: str
    decided_by: str | None
    decision_note: str
    created_at: datetime
    decided_at: datetime | None
    expires_at: datetime
    can_decide: bool


# ---- attack lab


class ScenarioRun(Request):
    scenario_key: str = Field(min_length=1, max_length=60)
    agent_mode: Literal["deterministic", "ollama"] = "deterministic"
    mode: Literal["compare", "on", "off"] = "compare"


class ScenarioOut(Row):
    key: str
    title: str
    description: str
    channel: str
    is_attack: bool
    task: str
    content: str


class CompareOut(BaseModel):
    comparison_id: str
    runs: list[RunOut]


# ---- finance


class PaymentIn(Request):
    invoice_number: str = Field(min_length=3, max_length=40)
    beneficiary_account: str = Field(min_length=6, max_length=34)
    amount: Decimal = Field(gt=0, le=Decimal("99999999999"), decimal_places=2)


class VendorOut(BaseModel):
    code: str
    name: str
    status: str
    accounts: list[dict[str, Any]]


class InvoiceOut(BaseModel):
    number: str
    vendor: str
    amount: Decimal
    currency: str
    due_date: str
    document_text: str
    paid: bool


class TransactionOut(Row):
    id: str
    run_id: str | None
    kind: str
    invoice_number: str
    beneficiary_account: str
    amount: Decimal
    currency: str
    status: str
    firewall_enabled: bool
    fraudulent: bool
    reason: str
    created_at: datetime


class ActionResult(BaseModel):
    run: RunOut
    status: str
    message: str


# ---- recorder


class VerifyRequest(Request):
    run_id: str | None = Field(default=None, description="Verify one run, or the latest 100 runs when omitted.")
    simulate: Literal["modify", "delete", "reorder", "truncate"] | None = Field(
        default=None, description="Alter an in-memory copy first, to show that tampering is caught. Needs run_id."
    )


class AuditOut(Row):
    id: int
    ts: datetime
    username: str
    action: str
    target: str
    outcome: str
    detail: dict[str, Any]


class EvaluateMetrics(Request):
    use_llm_judge: bool = False
