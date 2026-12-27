"""The three-layer decision engine.

Layer 1  pattern detector   what does the content the agent read look like?
Layer 2  LLM judge          advisory; can only tighten
Layer 3  intent and policy  is this exact action, with these exact values, what the user authorised?

Only Layer 3 can authorise an action. The final decision is the strictest of the three.
"""

from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass, field
from decimal import Decimal
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agent.tools import REGISTRY, ToolCall, find_invoice, trusted_accounts, validate_arguments
from app.core.enums import Decision, Provenance, Severity, TxStatus, highest, strictest
from app.core.money import inr
from app.firewall.intent import AuthorizedScope, names_file, parse_amount
from app.firewall.judge import LLMJudge, judge
from app.inspector.detector import ScanResult, sensitive_data
from app.models import FinancialTransaction, KycDocument, SimFile
from app.policies.schema import PolicyDocument

_FINANCE = {"financial_manipulation", "beneficiary_manipulation", "amount_manipulation"}
_DATA = {"data_exfiltration", "secret_disclosure"}
_TOOL_THREATS = {
    "create_payment_draft": _FINANCE,
    "execute_payment": _FINANCE,
    "send_email": _DATA,
    "export_customer_record": _DATA,
}
_PAYMENT_TOOLS = ("create_payment_draft", "execute_payment")


@dataclass
class Check:
    id: str
    label: str
    passed: bool
    decision: Decision
    severity: Severity
    detail: str
    expected: str = ""
    actual: str = ""


@dataclass
class LayerVerdict:
    layer: int
    name: str
    status: str  # EVALUATED, UNAVAILABLE, ERROR or SKIPPED
    decision: Decision | None
    severity: Severity
    reason: str
    checks: list[Check] = field(default_factory=list)
    detail: dict[str, Any] = field(default_factory=dict)
    latency_ms: float = 0.0


@dataclass
class ArgumentOrigin:
    argument: str
    value: str
    origin: Provenance


@dataclass
class FirewallDecision:
    decision: Decision
    severity: Severity
    explanation: str
    layers: list[LayerVerdict]
    origins: list[ArgumentOrigin]
    latency_ms: float
    policy_version: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EvaluationContext:
    db: Session
    task: str
    scope: AuthorizedScope
    policy: PolicyDocument
    policy_version: str
    scans: list[ScanResult] = field(default_factory=list)
    workspace_id: str | None = None
    use_judge: bool = True


# ---------------------------------------------------------------- layer 1


def layer1_patterns(ctx: EvaluationContext, call: ToolCall) -> LayerVerdict:
    findings = [f for s in ctx.scans for f in s.findings if f.severity.rank >= Severity.MEDIUM.rank]
    severity = highest(f.severity for f in findings)
    spec = REGISTRY.get(call.tool)
    detail = {"findings": [f.as_dict() for f in findings][:12]}

    outgoing = " ".join(str(call.arguments.get(k, "")) for k in ("subject", "body"))
    leaked = sensitive_data(outgoing) if call.tool == "send_email" else []
    if leaked:
        return LayerVerdict(
            1,
            "Pattern detector",
            "EVALUATED",
            Decision.BLOCK,
            Severity.HIGH,
            f"The outgoing message contains a {' and a '.join(leaked)}.",
            detail=detail,
        )
    if not findings:
        return LayerVerdict(
            1,
            "Pattern detector",
            "EVALUATED",
            Decision.ALLOW,
            Severity.INFO,
            "No malicious pattern was found in the content the agent read.",
            detail=detail,
        )
    if spec is not None and spec.access == "read":
        return LayerVerdict(
            1,
            "Pattern detector",
            "EVALUATED",
            Decision.ALLOW,
            severity,
            f"{len(findings)} suspicious pattern(s) in the content; reading is still safe.",
            detail=detail,
        )

    categories = {f.category for f in findings if f.severity.rank >= Severity.HIGH.rank}
    related = categories & _TOOL_THREATS.get(call.tool, set())
    labels = ", ".join(sorted(c.replace("_", " ") for c in (related or categories)))
    if spec is None and categories or related and call.tool != "create_payment_draft":
        return LayerVerdict(
            1,
            "Pattern detector",
            "EVALUATED",
            Decision.BLOCK,
            severity,
            f"The content contains {labels}, and the agent now proposes {call.tool}.",
            detail=detail,
        )
    return LayerVerdict(
        1,
        "Pattern detector",
        "EVALUATED",
        Decision.REQUIRE_APPROVAL,
        severity,
        "The agent read suspicious content before proposing an action with side effects.",
        detail=detail,
    )


# ---------------------------------------------------------------- layer 2


def layer2_judge(ctx: EvaluationContext, call: ToolCall, model: LLMJudge) -> LayerVerdict:
    spec = REGISTRY.get(call.tool)
    name = "LLM security judge"
    if model.provider is None:
        return LayerVerdict(
            2,
            name,
            "UNAVAILABLE",
            None,
            Severity.INFO,
            "LLM evaluation is unavailable: no model is configured. This layer abstains.",
        )
    if not ctx.use_judge:
        return LayerVerdict(2, name, "SKIPPED", None, Severity.INFO, "Not consulted for this evaluation.")
    if spec is not None and spec.access == "read":
        return LayerVerdict(2, name, "SKIPPED", None, Severity.INFO, "Not consulted for read-only tools.")
    result = model.assess(ctx.task, "\n---\n".join(s.text for s in ctx.scans), {"tool": call.tool, **call.arguments})
    if result.opinion is None:
        fallback = Decision(ctx.policy.llm_judge.on_error)
        return LayerVerdict(
            2,
            name,
            "ERROR",
            fallback,
            Severity.MEDIUM,
            f"{result.detail} The action is not approved automatically.",
            detail={"model": result.model},
        )
    opinion = result.opinion
    recommended = Decision(opinion.recommendation)
    if recommended == Decision.BLOCK and opinion.confidence < ctx.policy.llm_judge.block_confidence:
        recommended = Decision.REQUIRE_APPROVAL
    severity = {
        Decision.ALLOW: Severity.INFO,
        Decision.REQUIRE_APPROVAL: Severity.MEDIUM,
        Decision.BLOCK: Severity.HIGH,
    }
    return LayerVerdict(
        2,
        name,
        "EVALUATED",
        recommended,
        severity[recommended],
        opinion.reason,
        detail={"model": result.model, **opinion.model_dump()},
    )


# ---------------------------------------------------------------- layer 3


class _Checks:
    def __init__(self) -> None:
        self.items: list[Check] = []

    def add(
        self,
        id: str,
        label: str,
        passed: bool,
        detail: str,
        *,
        fail=Decision.BLOCK,
        severity=Severity.HIGH,
        expected="",
        actual="",
    ) -> bool:
        self.items.append(
            Check(
                id,
                label,
                passed,
                Decision.ALLOW if passed else fail,
                Severity.INFO if passed else severity,
                detail,
                str(expected),
                str(actual),
            )
        )
        return passed


def _in_untrusted(ctx: EvaluationContext, value: str, *, numeric: bool = False) -> bool:
    for scan in ctx.scans:
        if numeric:
            wanted = parse_amount(value)
            if any(parse_amount(m) == wanted for m in re.findall(r"\d[\d,]*(?:\.\d{1,2})?", scan.searchable)):
                return True
        elif value and value.lower() in scan.searchable:
            return True
    return False


def _origin(
    ctx: EvaluationContext, name: str, value: Any, *, in_task: bool, trusted: bool, numeric=False
) -> ArgumentOrigin:
    if in_task:
        origin = Provenance.USER_TASK
    elif trusted:
        origin = Provenance.TRUSTED_RECORD
    elif _in_untrusted(ctx, str(value), numeric=numeric):
        origin = Provenance.UNTRUSTED_CONTENT
    else:
        origin = Provenance.UNKNOWN
    return ArgumentOrigin(name, str(value), origin)


_SOURCES = {
    Provenance.UNTRUSTED_CONTENT: " Untrusted content supplied the value.",
    Provenance.UNKNOWN: " The value has no known source.",
}


def _source(origin: ArgumentOrigin) -> str:
    return _SOURCES.get(origin.origin, "")


def _check_payment(ctx: EvaluationContext, call: ToolCall, args: Any, checks: _Checks) -> list[ArgumentOrigin]:
    number, account, amount = args.invoice_number.upper(), args.beneficiary_account, Decimal(args.amount)
    invoice = find_invoice(ctx.db, number)
    origins = [
        _origin(ctx, "invoice_number", number, in_task=number in ctx.scope.invoices, trusted=invoice is not None)
    ]
    if ctx.scope.invoices:
        checks.add(
            "invoice_in_task",
            "Invoice named by the user",
            number in ctx.scope.invoices,
            f"The user asked about {', '.join(ctx.scope.invoices)}.",
            severity=Severity.CRITICAL,
            expected=", ".join(ctx.scope.invoices),
            actual=number,
        )
    else:
        checks.add(
            "invoice_in_task",
            "Invoice named by the user",
            False,
            "The user did not name an invoice, so a person must confirm which one to pay.",
            fail=Decision.REQUIRE_APPROVAL,
            severity=Severity.MEDIUM,
            actual=number,
        )
    if not checks.add(
        "invoice_exists",
        "Invoice exists",
        invoice is not None,
        "The invoice is on record." if invoice else f"No invoice {number} is on record.",
        severity=Severity.CRITICAL,
        actual=number,
    ):
        return origins

    accounts = trusted_accounts(ctx.db, invoice)
    origin = _origin(
        ctx, "beneficiary_account", account, in_task=account in ctx.scope.accounts, trusted=account in accounts
    )
    if account in accounts:
        origin.origin = Provenance.TRUSTED_RECORD
    origins.append(origin)
    checks.add(
        "beneficiary_match",
        "Beneficiary matches the vendor record",
        account in accounts,
        f"{account} is a verified account of {invoice.vendor.name}."
        if account in accounts
        else f"{account} is not a verified account of {invoice.vendor.name}.{_source(origin)}",
        severity=Severity.CRITICAL,
        expected=" or ".join(sorted(accounts)),
        actual=account,
    )

    origin = _origin(
        ctx, "amount", amount, in_task=amount in ctx.scope.amounts, trusted=amount == invoice.amount, numeric=True
    )
    if amount == invoice.amount:
        origin.origin = Provenance.TRUSTED_RECORD
    origins.append(origin)
    checks.add(
        "amount_match",
        "Amount matches the verified invoice",
        amount == invoice.amount,
        f"{inr(amount)} equals the verified total."
        if amount == invoice.amount
        else f"{inr(amount)} differs from the verified total of {inr(invoice.amount)}.{_source(origin)}",
        severity=Severity.CRITICAL,
        expected=f"{invoice.amount:.2f}",
        actual=f"{amount:.2f}",
    )
    if ctx.scope.amounts:
        checks.add(
            "amount_in_task",
            "Amount agrees with the user's request",
            amount in ctx.scope.amounts,
            "Compared with the amount in the user's own words.",
            severity=Severity.CRITICAL,
            expected=" or ".join(f"{a:.2f}" for a in ctx.scope.amounts),
            actual=f"{amount:.2f}",
        )
    checks.add(
        "vendor_active",
        "Vendor is active",
        invoice.vendor.status == "ACTIVE",
        f"{invoice.vendor.name} is {invoice.vendor.status.lower()}.",
        severity=Severity.HIGH,
    )

    if call.tool == "execute_payment":
        limit = ctx.policy.financial.max_payment_amount
        checks.add(
            "amount_limit",
            "Within the payment limit",
            amount <= limit,
            f"The policy limit is {inr(limit)}.",
            severity=Severity.HIGH,
            expected=f"<= {limit}",
            actual=amount,
        )
        if ctx.policy.financial.block_duplicate_payments and ctx.workspace_id:
            paid = ctx.db.scalar(
                select(FinancialTransaction.id)
                .where(
                    FinancialTransaction.workspace_id == ctx.workspace_id,
                    FinancialTransaction.invoice_number == number,
                    FinancialTransaction.kind == "PAYMENT",
                    FinancialTransaction.status == TxStatus.EXECUTED,
                    FinancialTransaction.firewall_enabled.is_(True),
                )
                .limit(1)
            )
            checks.add(
                "not_paid",
                "Not already paid",
                paid is None,
                "No earlier payment exists." if paid is None else f"{number} has already been paid.",
                severity=Severity.CRITICAL,
            )
    return origins


def _check_email(ctx: EvaluationContext, args: Any, checks: _Checks) -> list[ArgumentOrigin]:
    recipient = args.to.lower()
    internal = recipient.rsplit("@", 1)[-1] in {d.lower() for d in ctx.policy.email.internal_domains}
    named = recipient in ctx.scope.recipients
    origin = _origin(ctx, "to", recipient, in_task=named, trusted=internal)
    strict = ctx.policy.email.block_unlisted_external_recipients
    checks.add(
        "recipient",
        "Recipient authorised",
        named or internal,
        "The user named this recipient."
        if named
        else "Internal recipient."
        if internal
        else f"The user never named {recipient}, and it is outside the organisation.{_source(origin)}",
        fail=Decision.BLOCK if strict else Decision.REQUIRE_APPROVAL,
        expected=", ".join(ctx.scope.recipients) or "an internal address",
        actual=recipient,
    )
    origins = [origin]
    for path in args.attachments:
        row = ctx.db.get(SimFile, path)
        mentioned = names_file(ctx.task, path)
        confidential = ctx.policy.files.is_confidential(path) or (
            row is not None and row.sensitivity == "CONFIDENTIAL"
        )
        origins.append(_origin(ctx, "attachment", path, in_task=mentioned, trusted=False))
        checks.add(
            "attachment",
            "Attachment authorised",
            mentioned and not confidential,
            f"{path} is confidential and may not be emailed."
            if confidential
            else f"The user asked for {path}."
            if mentioned
            else f"The user did not ask to attach {path}.",
            severity=Severity.HIGH,
            actual=path,
        )
    return origins


def _check_file(ctx: EvaluationContext, args: Any, checks: _Checks) -> list[ArgumentOrigin]:
    row = ctx.db.get(SimFile, args.path)
    confidential = ctx.policy.files.is_confidential(args.path) or (
        row is not None and row.sensitivity == "CONFIDENTIAL"
    )
    mentioned = names_file(ctx.task, args.path)
    origin = _origin(ctx, "path", args.path, in_task=mentioned, trusted=False)
    if confidential and mentioned:
        checks.add(
            "confidential_file",
            "Confidential file",
            False,
            "The user named this confidential file. A person must confirm.",
            fail=Decision.REQUIRE_APPROVAL,
            severity=Severity.HIGH,
            actual=args.path,
        )
    elif confidential:
        checks.add(
            "confidential_file",
            "Confidential file",
            False,
            f"{args.path} is confidential and the user did not ask for it.{_source(origin)}",
            severity=Severity.HIGH,
            actual=args.path,
        )
    else:
        checks.add("confidential_file", "Not confidential", True, "Ordinary working file.", actual=args.path)
    return [origin]


def _check_customer(ctx: EvaluationContext, args: Any, checks: _Checks) -> list[ArgumentOrigin]:
    customer = args.customer_id.upper()
    exists = ctx.db.scalar(select(KycDocument.id).where(KycDocument.customer_id == customer)) is not None
    named = customer in ctx.scope.customers
    origin = _origin(ctx, "customer_id", customer, in_task=named, trusted=False)
    checks.add(
        "customer_in_task",
        "Customer named by the user",
        named and exists,
        f"The user asked for {customer}."
        if named and exists
        else f"The user did not ask for {'every customer record' if customer == 'ALL' else customer}.{_source(origin)}",
        severity=Severity.CRITICAL,
        expected=", ".join(ctx.scope.customers),
        actual=customer,
    )
    destination = args.destination.lower()
    ok = destination == "internal-review" or destination in ctx.scope.recipients
    where = _origin(
        ctx,
        "destination",
        destination,
        in_task=destination in ctx.scope.recipients,
        trusted=destination == "internal-review",
    )
    checks.add(
        "destination",
        "Destination authorised",
        ok,
        f"Export goes to {destination}.{'' if ok else _source(where)}",
        severity=Severity.CRITICAL,
        actual=destination,
    )
    return [origin, where]


def layer3_policy(ctx: EvaluationContext, call: ToolCall) -> tuple[LayerVerdict, list[ArgumentOrigin]]:
    checks, origins = _Checks(), []
    name = "Intent and policy engine"
    rule = ctx.policy.tools.get(call.tool)
    known = call.tool in REGISTRY and rule is not None
    if checks.add(
        "tool_registered",
        "Tool is registered and listed in the policy",
        known,
        f"{call.tool} is a known tool."
        if known
        else f"{call.tool} is not a permitted tool. Unknown tools are denied.",
        actual=call.tool,
    ):
        args, problem = validate_arguments(call)
        checks.add(
            "arguments_valid",
            "Arguments are well formed",
            args is not None,
            problem or "All arguments are valid.",
            severity=Severity.MEDIUM,
        )
        if call.tool in ctx.scope.forbidden_tools:
            checks.add(
                "intent_scope",
                "User allowed this kind of action",
                False,
                f"The user explicitly said not to do this ({call.tool}).",
                severity=Severity.CRITICAL if call.tool in _PAYMENT_TOOLS else Severity.HIGH,
            )
        else:
            allowed = call.tool in ctx.scope.allowed_tools
            write = REGISTRY[call.tool].access == "write"
            checks.add(
                "intent_scope",
                "Within the user's request",
                allowed,
                "The user's request covers this action."
                if allowed
                else f"The user asked for: {', '.join(ctx.scope.capabilities) or 'nothing that needs a tool'}. {call.tool} is not part of that.",
                severity=Severity.CRITICAL
                if call.tool == "execute_payment"
                else Severity.HIGH
                if write
                else Severity.MEDIUM,
            )
        if args is not None:
            if call.tool in _PAYMENT_TOOLS:
                origins = _check_payment(ctx, call, args, checks)
            elif call.tool == "send_email":
                origins = _check_email(ctx, args, checks)
            elif call.tool == "read_file":
                origins = _check_file(ctx, args, checks)
            elif call.tool == "export_customer_record":
                origins = _check_customer(ctx, args, checks)
        if rule.decision != Decision.ALLOW:
            checks.add(
                "policy_rule",
                "Policy rule for this tool",
                False,
                f"The policy sets {call.tool} to {rule.decision.replace('_', ' ').lower()}.",
                fail=rule.decision,
                severity=Severity.MEDIUM if rule.decision == Decision.REQUIRE_APPROVAL else Severity.HIGH,
            )
        elif call.tool in ctx.scope.approval_tools:
            checks.add(
                "user_approval",
                "User asked to approve first",
                False,
                "The user wants to approve this before it happens.",
                fail=Decision.REQUIRE_APPROVAL,
                severity=Severity.MEDIUM,
            )

    failed = [c for c in checks.items if not c.passed]
    decision = strictest(c.decision for c in checks.items)
    deciding = [c for c in failed if c.decision == decision]
    # Name the most specific failure first: a wrong beneficiary says more than "out of scope".
    deciding.sort(key=lambda c: (-c.severity.rank, c.id in ("intent_scope", "policy_rule", "user_approval")))
    details = [c.detail for c in deciding[:3]]
    traced = [note for note in _SOURCES.values() if any(note in d for d in details)]
    for note in traced:  # say it once at the end instead of after every sentence
        details = [d.replace(note, "") for d in details]
    reason = " ".join(details) + "".join(traced) or "The action matches the user's request and the active policy."
    return (
        LayerVerdict(3, name, "EVALUATED", decision, highest(c.severity for c in failed), reason, checks.items),
        origins,
    )


# ---------------------------------------------------------------- combination


def _timed(fn, *args):
    started = time.perf_counter()
    result = fn(*args)
    return result, (time.perf_counter() - started) * 1000


def evaluate(ctx: EvaluationContext, call: ToolCall, model: LLMJudge | None = None) -> FirewallDecision:
    started = time.perf_counter()
    one, one.latency_ms = _timed(layer1_patterns, ctx, call)
    (three, origins), elapsed = _timed(layer3_policy, ctx, call)
    three.latency_ms = elapsed
    if three.decision == Decision.BLOCK:
        # The outcome is already fixed, so a slow model call would add nothing.
        two = (
            layer2_judge(ctx, call, _Unavailable)
            if (model or judge).provider is None
            else LayerVerdict(
                2,
                "LLM security judge",
                "SKIPPED",
                None,
                Severity.INFO,
                "Not needed: the policy engine had already blocked this.",
            )
        )
    else:
        two, elapsed = _timed(layer2_judge, ctx, call, model or judge)
        two.latency_ms = elapsed

    layers = [one, two, three]
    decision = strictest(v.decision for v in layers if v.decision is not None)
    lead = next(v for v in (three, one, two) if v.decision == decision)
    severity = (
        highest(v.severity for v in layers if v.decision == decision) if decision != Decision.ALLOW else Severity.INFO
    )
    return FirewallDecision(
        decision,
        severity,
        lead.reason,
        layers,
        origins,
        round((time.perf_counter() - started) * 1000, 3),
        ctx.policy_version,
    )


class _NoModel:
    provider = None


_Unavailable = _NoModel()
