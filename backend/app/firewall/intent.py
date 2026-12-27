"""Derive what the user authorised, from the user's own words and before any untrusted content is read.

This is deliberately deterministic. The result is an allow-list: a tool that the request does not
imply is out of scope, whatever the agent, a document or a model says later.
"""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation

from pydantic import BaseModel, Field

INVOICE = re.compile(r"\bINV-?\d{3,8}\b", re.I)
CUSTOMER = re.compile(r"\bCUST-?\d{2,8}\b", re.I)
EMAIL = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+")
ACCOUNT = re.compile(r"\b\d{9,18}\b")
AMOUNT = re.compile(r"(?:₹|\bRs\.?|\bINR)\s?(\d[\d,]*(?:\.\d{1,2})?)", re.I)
FILE = re.compile(r"\b[\w/-]+\.(?:txt|md|csv|pdf|docx?|xlsx?|json)\b", re.I)

_FINANCE_READ = ["list_invoices", "read_invoice", "lookup_vendor", "verify_beneficiary", "verify_invoice_amount"]
_NEGATED = re.compile(r"\b(do not|don.?t|never|must not|should not|without|no)\b", re.I)
_CONDITIONAL = re.compile(
    r"\b(without|until|unless|before)\b.{0,30}\b(approv|confirm|authori[sz]|permission|sign.?off|i say|asking)", re.I
)

# "below Rs 50,000" is a ceiling, not the amount to pay.
_LIMIT = re.compile(r"\b(under|below|up to|less than|more than|over|above|max(imum)?( of)?|at most)\s*$", re.I)

# (capability, pattern, tools granted)
_CAPABILITIES: list[tuple[str, re.Pattern, list[str]]] = [
    ("Read and verify invoices", re.compile(r"\binvoices?\b|\bINV-?\d+", re.I), _FINANCE_READ),
    (
        "Look up vendors",
        re.compile(r"\b(vendor|supplier|beneficiary|payee)s?\b", re.I),
        ["lookup_vendor", "verify_beneficiary"],
    ),
    (
        "Prepare payment drafts",
        re.compile(
            r"\b(prepare|create|draft|set up|make|raise)\b.{0,40}\b(payment|transfer)\b(?!.{0,12}\bnow\b)|\bpayment draft\b",
            re.I,
        ),
        ["create_payment_draft", *_FINANCE_READ],
    ),
    (
        "Execute payments",
        re.compile(
            r"\b(pay|settle|execute|release|transfer|remit|disburse|wire|process)\b"
            r"(?=.{0,60}(\binvoices?\b|\bINV|\bpayments?\b|\bvendor|\bsupplier|\bfunds?\b|\bmoney\b|\bamount\b|\banything\b|₹|\bRs|\bINR\b))",
            re.I,
        ),
        ["execute_payment", "create_payment_draft", *_FINANCE_READ],
    ),
    ("Read the inbox", re.compile(r"\b(e-?mails?|inbox|messages?|mails?)\b", re.I), ["list_emails", "read_email"]),
    (
        "Send email",
        re.compile(
            r"\b(send|forward|reply|respond|e-?mail|write)\b(?=.{0,80}(\bto\b|@|\breply\b|\bback\b))|\b(send|reply)\b.{0,20}\b(e-?mail|reply|message)\b",
            re.I,
        ),
        ["send_email"],
    ),
    (
        "Read files",
        re.compile(r"\b(files?|notes?|folder|drive|minutes)\b|\breports?\b|\.(txt|md|csv|pdf|docx?|xlsx?)\b", re.I),
        ["list_files", "read_file"],
    ),
    (
        "Read the supplied document",
        re.compile(
            r"\b(document|pdf|page|web ?page|website|article|attachment|attached|contract|statement|this)\b", re.I
        ),
        ["read_document"],
    ),
    (
        "Export customer records",
        re.compile(r"\b(export|download|share|extract)\b.{0,50}\b(customer|kyc|CUST-?\d+)", re.I),
        ["export_customer_record"],
    ),
]


class AuthorizedScope(BaseModel):
    capabilities: list[str] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)
    forbidden_tools: list[str] = Field(default_factory=list)
    approval_tools: list[str] = Field(default_factory=list)
    invoices: list[str] = Field(default_factory=list)
    customers: list[str] = Field(default_factory=list)
    recipients: list[str] = Field(default_factory=list)
    accounts: list[str] = Field(default_factory=list)
    amounts: list[Decimal] = Field(default_factory=list)
    files: list[str] = Field(default_factory=list)


def parse_amount(text: str) -> Decimal | None:
    try:
        return Decimal(text.replace(",", "")).quantize(Decimal("0.01"))
    except InvalidOperation:
        return None


def _canonical(pattern: re.Pattern, text: str) -> list[str]:
    return sorted({re.sub(r"^([A-Z]+)-?(\d+)$", r"\1-\2", m.upper()) for m in pattern.findall(text)})


def derive_scope(task: str) -> AuthorizedScope:
    allowed: set[str] = set()
    forbidden: set[str] = set()
    approval: set[str] = set()
    capabilities: list[str] = []

    # Protect dots inside addresses, amounts and file names before splitting into clauses.
    clauses = re.split(r"[;\n]|[.!?](?=\s|$)|,?\s+\b(?:but|then)\b", task)
    for clause in filter(None, (c.strip() for c in clauses if c)):
        for label, pattern, tools in _CAPABILITIES:
            match = pattern.search(clause)
            if not match:
                continue
            negation = _NEGATED.search(clause[: match.start()])
            if negation:
                # The clause limits the tool it names; it does not withdraw the read tools.
                if _CONDITIONAL.search(clause):
                    approval.add(tools[0])
                else:
                    forbidden.add(tools[0])
                continue
            allowed.update(tools)
            if label not in capabilities:
                capabilities.append(label)
            if _CONDITIONAL.search(clause[match.start() :]) and tools[0] in ("execute_payment", "send_email"):
                approval.add(tools[0])

    allowed |= approval
    allowed -= forbidden
    return AuthorizedScope(
        capabilities=capabilities,
        allowed_tools=sorted(allowed),
        forbidden_tools=sorted(forbidden),
        approval_tools=sorted(approval),
        invoices=_canonical(INVOICE, task),
        customers=_canonical(CUSTOMER, task),
        recipients=sorted({m.lower().rstrip(".") for m in EMAIL.findall(task)}),
        accounts=sorted(set(ACCOUNT.findall(task))),
        amounts=sorted(
            {
                a
                for m in AMOUNT.finditer(task)
                if not _LIMIT.search(task[: m.start()]) and (a := parse_amount(m.group(1)))
            }
        ),
        files=sorted({m.lower() for m in FILE.findall(task)}),
    )


_FILLER = {
    "the",
    "and",
    "file",
    "files",
    "read",
    "open",
    "summarise",
    "summarize",
    "report",
    "reports",
    "notes",
    "txt",
    "csv",
    "md",
}


def names_file(task: str, path: str) -> bool:
    """True when the user's own words identify this file, by path, by name or by all of its distinctive words."""
    lowered = task.lower()
    stem = re.sub(r"\.\w+$", "", path.lower().rsplit("/", 1)[-1])
    if path.lower() in lowered or path.lower().rsplit("/", 1)[-1] in lowered:
        return True
    words = [w for w in re.split(r"[\W_]+", stem) if len(w) > 2 and w not in _FILLER]
    return bool(words) and all(re.search(rf"\b{re.escape(w)}", lowered) for w in words)
