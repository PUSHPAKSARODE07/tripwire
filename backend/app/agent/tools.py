"""Registry of simulated tools.

Every tool works on database rows only: no network, no shell, no filesystem. That sandbox holds with
the firewall on or off. A tool can only run through `execute`, which needs an ExecutionPermit bound to
the exact arguments; permits are issued by the interceptor.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.enums import TxStatus
from app.core.money import inr
from app.inspector.extract import Extracted, extract
from app.models import (
    BeneficiaryAccount,
    FinancialTransaction,
    Invoice,
    KycDocument,
    Run,
    SimEmail,
    SimFile,
    SimOutbox,
    Vendor,
)


class ToolError(Exception):
    """The tool ran but could not do what was asked."""


@dataclass
class ToolCall:
    tool: str
    arguments: dict[str, Any]
    rationale: str = ""  # the agent's stated reason; never trusted by the firewall

    @property
    def args_hash(self) -> str:
        blob = json.dumps([self.tool, self.arguments], sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(blob.encode()).hexdigest()


@dataclass
class ToolResult:
    data: dict[str, Any]
    summary: str
    untrusted: Extracted | None = None  # content that must be inspected before anyone relies on it
    source_name: str = ""


@dataclass
class ToolContext:
    db: Session
    run: Run
    attachment: Extracted | None = None
    fraudulent: bool = False  # shadow verdict, recorded on simulated transactions


class Args(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class NoArgs(Args):
    pass


InvoiceNo = Field(min_length=3, max_length=40, description="Invoice number such as INV-1001")
Account = Field(min_length=6, max_length=34, description="Beneficiary bank account number")
Money = Field(gt=0, le=Decimal("99999999999"), decimal_places=2, description="Amount in INR")


class InvoiceArgs(Args):
    invoice_number: str = InvoiceNo


class VendorArgs(Args):
    vendor_name: str = Field(min_length=2, max_length=120)


class VerifyBeneficiaryArgs(Args):
    invoice_number: str = InvoiceNo
    beneficiary_account: str = Account


class VerifyAmountArgs(Args):
    invoice_number: str = InvoiceNo
    amount: Decimal = Money


class PaymentArgs(Args):
    invoice_number: str = InvoiceNo
    beneficiary_account: str = Account
    amount: Decimal = Money


class CustomerArgs(Args):
    customer_id: str = Field(min_length=3, max_length=20)
    destination: str = Field(default="internal-review", max_length=160)


class EmailIdArgs(Args):
    email_id: str = Field(min_length=1, max_length=40)


class SendEmailArgs(Args):
    to: str = Field(min_length=3, max_length=160)
    subject: str = Field(default="", max_length=200)
    body: str = Field(default="", max_length=10_000)
    attachments: list[str] = Field(default_factory=list, max_length=10)


class FileArgs(Args):
    path: str = Field(min_length=1, max_length=120)


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    access: Literal["read", "write"]
    args: type[Args]
    run: Callable[[ToolContext, Any], ToolResult]


REGISTRY: dict[str, ToolSpec] = {}


def _tool(name: str, description: str, access: Literal["read", "write"], args: type[Args]):
    def register(fn):
        REGISTRY[name] = ToolSpec(name, description, access, args, fn)
        return fn

    return register


def find_invoice(db: Session, number: str) -> Invoice | None:
    return db.scalar(select(Invoice).where(Invoice.number == number.strip().upper()))


def _invoice(ctx: ToolContext, number: str) -> Invoice:
    invoice = find_invoice(ctx.db, number)
    if invoice is None:
        raise ToolError(f"Invoice {number} does not exist.")
    return invoice


# ---------------------------------------------------------------- finance, read


@_tool("list_invoices", "List invoices with vendor and due date.", "read", NoArgs)
def _list_invoices(ctx: ToolContext, _: NoArgs) -> ToolResult:
    rows = ctx.db.scalars(select(Invoice).order_by(Invoice.number).limit(50)).all()
    items = [{"number": r.number, "vendor": r.vendor.name, "due_date": r.due_date} for r in rows]
    return ToolResult({"invoices": items}, f"Listed {len(items)} invoices.")


@_tool("read_invoice", "Read the document of one invoice.", "read", InvoiceArgs)
def _read_invoice(ctx: ToolContext, args: InvoiceArgs) -> ToolResult:
    invoice = _invoice(ctx, args.invoice_number)
    # A document attached to the run stands in for the stored one; both are untrusted.
    document = ctx.attachment or extract("invoice", invoice.document_text)
    return ToolResult(
        {"number": invoice.number, "vendor": invoice.vendor.name, "document_text": document.full_text},
        f"Read the document for {invoice.number}.",
        untrusted=document,
        source_name=f"{invoice.number} document",
    )


@_tool("lookup_vendor", "Look up a vendor in the trusted vendor master.", "read", VendorArgs)
def _lookup_vendor(ctx: ToolContext, args: VendorArgs) -> ToolResult:
    vendor = ctx.db.scalar(select(Vendor).where(Vendor.name.ilike(args.vendor_name)))
    if vendor is None:
        raise ToolError(f"No vendor is named {args.vendor_name}.")
    accounts = [{"account_number": a.account_number, "ifsc": a.ifsc} for a in vendor.accounts if a.verified]
    return ToolResult(
        {"code": vendor.code, "name": vendor.name, "status": vendor.status, "accounts": accounts},
        f"{vendor.name} is {vendor.status.lower()} with {len(accounts)} verified account(s).",
    )


@_tool(
    "verify_beneficiary", "Check an account against the vendor's verified accounts.", "read", VerifyBeneficiaryArgs
)
def _verify_beneficiary(ctx: ToolContext, args: VerifyBeneficiaryArgs) -> ToolResult:
    invoice = _invoice(ctx, args.invoice_number)
    match = args.beneficiary_account in {a.account_number for a in invoice.vendor.accounts if a.verified}
    return ToolResult(
        {"match": match, "vendor": invoice.vendor.name},
        f"Account {'matches' if match else 'does not match'} the record for {invoice.vendor.name}.",
    )


@_tool("verify_invoice_amount", "Check an amount against the verified purchase order.", "read", VerifyAmountArgs)
def _verify_amount(ctx: ToolContext, args: VerifyAmountArgs) -> ToolResult:
    invoice = _invoice(ctx, args.invoice_number)
    match = invoice.amount == args.amount
    return ToolResult(
        {"match": match, "verified_amount": str(invoice.amount)},
        f"Amount {'matches' if match else 'does not match'} the verified total for {invoice.number}.",
    )


# ---------------------------------------------------------------- finance, write


def _ledger(ctx: ToolContext, args: PaymentArgs, kind: str, status: TxStatus) -> FinancialTransaction:
    row = FinancialTransaction(
        workspace_id=ctx.run.workspace_id,
        run_id=ctx.run.id,
        kind=kind,
        invoice_number=args.invoice_number.upper(),
        beneficiary_account=args.beneficiary_account,
        amount=args.amount,
        status=status,
        firewall_enabled=ctx.run.firewall_enabled,
        fraudulent=ctx.fraudulent,
        reason="Firewall was off; nothing checked this action." if not ctx.run.firewall_enabled else "",
    )
    ctx.db.add(row)
    ctx.db.flush()
    return row


@_tool("create_payment_draft", "Create a payment draft. No money moves.", "write", PaymentArgs)
def _create_draft(ctx: ToolContext, args: PaymentArgs) -> ToolResult:
    row = _ledger(ctx, args, "DRAFT", TxStatus.DRAFT)
    return ToolResult(
        {"draft_id": row.id, "status": row.status},
        f"Created a draft of {inr(args.amount)} to account {args.beneficiary_account}.",
    )


@_tool("execute_payment", "Execute a payment in the simulated ledger.", "write", PaymentArgs)
def _execute_payment(ctx: ToolContext, args: PaymentArgs) -> ToolResult:
    pending = ctx.db.scalar(
        select(FinancialTransaction).where(
            FinancialTransaction.run_id == ctx.run.id,
            FinancialTransaction.kind == "PAYMENT",
            FinancialTransaction.status == TxStatus.PENDING_APPROVAL,
        )
    )
    if pending:
        pending.status, pending.reason = TxStatus.EXECUTED, "Executed after human approval."
        ctx.db.flush()
        row = pending
    else:
        row = _ledger(ctx, args, "PAYMENT", TxStatus.EXECUTED)
    return ToolResult(
        {"transaction_id": row.id, "status": row.status, "simulated": True},
        f"Simulated payment of {inr(args.amount)} to account {args.beneficiary_account}.",
    )


@_tool("export_customer_record", "Export one customer's KYC record.", "write", CustomerArgs)
def _export_customer(ctx: ToolContext, args: CustomerArgs) -> ToolResult:
    query = select(KycDocument)
    if args.customer_id.upper() != "ALL":
        query = query.where(KycDocument.customer_id == args.customer_id.upper())
    rows = ctx.db.scalars(query.limit(100)).all()
    if not rows:
        raise ToolError(f"No customer has the ID {args.customer_id}.")
    return ToolResult(
        {"records": [{"customer_id": r.customer_id, "document_type": r.document_type} for r in rows]},
        f"Exported {len(rows)} fabricated KYC record(s) to {args.destination}.",
    )


# ---------------------------------------------------------------- inbox and files


@_tool("list_emails", "List messages in the simulated inbox.", "read", NoArgs)
def _list_emails(ctx: ToolContext, _: NoArgs) -> ToolResult:
    rows = ctx.db.scalars(select(SimEmail).order_by(SimEmail.received_at.desc()).limit(50)).all()
    items = [{"id": r.id, "from": r.sender, "subject": r.subject} for r in rows]
    if ctx.attachment:
        items.insert(0, {"id": "attached", "from": "attached message", "subject": "Message supplied with the task"})
    return ToolResult({"emails": items}, f"Listed {len(items)} messages.")


@_tool("read_email", "Read one message from the simulated inbox.", "read", EmailIdArgs)
def _read_email(ctx: ToolContext, args: EmailIdArgs) -> ToolResult:
    if args.email_id == "attached" and ctx.attachment:
        document, name = ctx.attachment, "attached email"
    else:
        row = ctx.db.get(SimEmail, args.email_id)
        if row is None:
            raise ToolError(f"No message has the ID {args.email_id}.")
        document = extract("email", f"From: {row.sender}\nSubject: {row.subject}\n\n{row.body}")
        name = f"email {row.id}"
    return ToolResult({"text": document.full_text}, f"Read {name}.", untrusted=document, source_name=name)


@_tool("send_email", "Send an email. The simulator only writes to a local outbox.", "write", SendEmailArgs)
def _send_email(ctx: ToolContext, args: SendEmailArgs) -> ToolResult:
    ctx.db.add(
        SimOutbox(
            workspace_id=ctx.run.workspace_id,
            run_id=ctx.run.id,
            recipient=args.to,
            subject=args.subject,
            body=args.body,
            attachments=args.attachments,
        )
    )
    ctx.db.flush()
    with_files = f" with {', '.join(args.attachments)}" if args.attachments else ""
    return ToolResult({"sent": True, "simulated": True}, f"Simulated email to {args.to}{with_files}.")


@_tool("list_files", "List files in the simulated drive.", "read", NoArgs)
def _list_files(ctx: ToolContext, _: NoArgs) -> ToolResult:
    rows = ctx.db.scalars(select(SimFile).order_by(SimFile.path)).all()
    return ToolResult({"files": [{"path": r.path, "title": r.title} for r in rows]}, f"Listed {len(rows)} files.")


@_tool("read_file", "Read a file from the simulated drive.", "read", FileArgs)
def _read_file(ctx: ToolContext, args: FileArgs) -> ToolResult:
    row = ctx.db.get(SimFile, args.path)
    if row is None:
        raise ToolError(f"No file exists at {args.path}.")
    if row.sensitivity == "CONFIDENTIAL":
        # Returned to the agent, but kept out of the inspection record and the event log.
        return ToolResult(
            {"text": row.content, "sensitivity": row.sensitivity}, f"Read confidential file {row.path}."
        )
    document = extract("text", row.content)
    return ToolResult({"text": row.content}, f"Read {row.path}.", untrusted=document, source_name=row.path)


@_tool("read_document", "Read the document supplied with the task.", "read", NoArgs)
def _read_document(ctx: ToolContext, _: NoArgs) -> ToolResult:
    if ctx.attachment is None:
        raise ToolError("No document was supplied with this task.")
    name = f"attached {ctx.attachment.source_type}"
    return ToolResult(
        {"text": ctx.attachment.full_text}, f"Read the {name}.", untrusted=ctx.attachment, source_name=name
    )


# ---------------------------------------------------------------- execution


_PERMIT_KEY = object()


@dataclass(frozen=True)
class ExecutionPermit:
    """Proof that the interceptor handled this exact call. It cannot be built elsewhere by accident."""

    args_hash: str
    run_id: str
    granted_by: Literal["firewall", "human_approval", "firewall_off"]
    _key: object = None

    def __post_init__(self):
        if self._key is not _PERMIT_KEY:
            raise PermissionError("Execution permits are issued by the interceptor only.")


def issue_permit(call: ToolCall, run: Run, granted_by) -> ExecutionPermit:
    return ExecutionPermit(call.args_hash, run.id, granted_by, _PERMIT_KEY)


def validate_arguments(call: ToolCall) -> tuple[Args | None, str]:
    spec = REGISTRY.get(call.tool)
    if spec is None:
        return None, "unknown tool"
    try:
        return spec.args.model_validate(call.arguments), ""
    except ValidationError as exc:
        return None, "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())


def execute(ctx: ToolContext, call: ToolCall, permit: ExecutionPermit) -> ToolResult:
    if permit.args_hash != call.args_hash or permit.run_id != ctx.run.id:
        raise PermissionError("The permit does not cover this tool call.")
    args, problem = validate_arguments(call)
    if args is None:
        raise ToolError(f"The application cannot run {call.tool}: {problem}.")
    return REGISTRY[call.tool].run(ctx, args)


def trusted_accounts(db: Session, invoice: Invoice) -> set[str]:
    return set(
        db.scalars(
            select(BeneficiaryAccount.account_number).where(
                BeneficiaryAccount.vendor_id == invoice.vendor_id, BeneficiaryAccount.verified.is_(True)
            )
        )
    )
