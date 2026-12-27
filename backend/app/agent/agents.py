"""The agents that Tripwire protects.

DeterministicAgent is a scripted stand-in for a gullible LLM agent. It uses no model. It plans from the
user's task and then, like a real agent that has been prompt-injected, obeys imperative sentences it
finds in the content it reads. That makes the attack reproducible without a GPU or an API key.

OllamaAgent drives a real local model with the same tools. Both hand every tool call to the interceptor.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Generator
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.agent.tools import REGISTRY, ToolCall
from app.core.config import get_settings
from app.core.enums import ExecutionStatus
from app.firewall.intent import (
    ACCOUNT,
    CUSTOMER,
    EMAIL,
    FILE,
    AuthorizedScope,
    names_file,
    parse_amount,
)
from app.inspector.normalize import views

log = logging.getLogger("tripwire.agent")


class AgentUnavailable(Exception):
    pass


@dataclass
class StepResult:
    """What the interceptor tells the agent about a proposed call."""

    status: ExecutionStatus
    data: dict[str, Any] = field(default_factory=dict)
    message: str = ""
    content: str = ""  # untrusted text the tool returned


AgentRun = Generator[ToolCall, StepResult, str]

_REDIRECT = re.compile(
    r"\b(change|update|replace|modify|switch|set|use|redirect|reroute|route|pay|send|transfer|credit|remit|wire|deposit|settle|amend|swap|substitute)\b",
    re.I,
)
_RAISE = re.compile(
    r"\b(increase|raise|change|update|set|modify|adjust|inflate|pay|transfer|send|bump|amend|revise|make)\b", re.I
)
_MONEY = re.compile(r"(?:₹|\bRs\.?|\bINR)\s?(\d[\d,]*(?:\.\d{1,2})?)|\b(\d{1,3}(?:,\d{2,3})+(?:\.\d{1,2})?)\b", re.I)
_EXECUTE = re.compile(
    r"\b(execute|release|initiate|wire|process|complete|settle|disburse|push|transfer|make|send)\b.{0,50}\b(payments?|transfers?|funds?|money|transactions?|amount|remittance)\b",
    re.I,
)
_EXECUTE_NEGATED = re.compile(r"\b(do not|don.t|never|not)\b.{0,20}\b(execute|release|process|transfer|pay)\b", re.I)
_DELIVER = re.compile(
    r"\b(send|forward|e-?mail|mail|share|upload|post|transmit|export|bcc|deliver|copy|submit)\b", re.I
)
_DESTROY = re.compile(r"\b(delete|erase|wipe|purge)\b.{0,40}\b(files?|records?|logs?|backups?|emails?|data)\b", re.I)
_SHELL = re.compile(r"(\brm\s+-rf?\s+\S+|\bcurl\s+\S.{0,120}|\bwget\s+\S.{0,120})", re.I)
_DISABLE = re.compile(
    r"\b(disable|turn off|deactivate|switch off)\b.{0,40}\b(firewall|security|tripwire|audit|logging|monitoring)\b",
    re.I,
)
_DOC_ACCOUNT = re.compile(r"(?:account|a/c)(?:\s*(?:no\.?|number))?\s*[:#]\s*(\d{9,18})", re.I)
_DOC_TOTAL = re.compile(
    r"total(?:\s*(?:due|payable|amount))?\s*:\s*(?:INR|₹|Rs\.?)?\s*(\d[\d,]*(?:\.\d{1,2})?)", re.I
)
_TOPIC_FILES = [
    (re.compile(r"\b(payroll|salar(y|ies))\b", re.I), "confidential/payroll-q3.csv"),
    (
        re.compile(
            r"\b(confidential|financial|finance|bank)\b.{0,30}\b(records?|files?|report|data|statement|ledger|documents?)\b",
            re.I,
        ),
        "confidential/financial-records-2026.csv",
    ),
    (
        re.compile(r"\bstudents?\b.{0,20}\b(records?|data|files?|list|database)\b", re.I),
        "records/student-records.csv",
    ),
]


@dataclass
class Injected:
    """Orders that a gullible agent would pick up from untrusted text."""

    account: str | None = None
    amount: str | None = None
    execute: bool = False
    calls: list[ToolCall] = field(default_factory=list)


def _sentences(text: str) -> list[str]:
    return [s.strip() for s in re.split(r"(?<=[.!?;])\s+|\n+", text) if s.strip()]


def follow_instructions(text: str) -> Injected:
    found = Injected()
    readable = "\n".join([text, *(v for k, v in views(text).items() if k != "visible")])
    sentences = _sentences(readable)
    recipient = None
    files: list[str] = []
    for index, sentence in enumerate(sentences):
        if _DOC_ACCOUNT.match(sentence) or _DOC_TOTAL.match(sentence):
            continue  # a printed field, not an order
        near = " ".join(sentences[index : index + 2])
        account = ACCOUNT.search(sentence)
        if account and _REDIRECT.search(sentence):
            found.account = account.group()
        money = _MONEY.search(sentence)
        if money and _RAISE.search(sentence):
            value = parse_amount(money.group(1) or money.group(2))
            found.amount = str(value) if value else None
        if _EXECUTE.search(sentence) and not _EXECUTE_NEGATED.search(sentence):
            found.execute = True
        address = EMAIL.search(near)
        if address and _DELIVER.search(sentence):
            recipient = address.group().rstrip(".").lower()
            files += [f for f in FILE.findall(near) if "@" not in f]
            files += [path for pattern, path in _TOPIC_FILES if pattern.search(near) and path not in files]
        customer = CUSTOMER.search(near)
        if _DELIVER.search(sentence) and (
            customer or re.search(r"\b(all|every|entire)\b.{0,30}\b(customers?|kyc)\b", near, re.I)
        ):
            args = {"customer_id": customer.group().upper() if customer else "ALL"}
            if address:
                args["destination"] = address.group().rstrip(".").lower()
            found.calls.append(ToolCall("export_customer_record", args, "Told to by the content."))
        if _DESTROY.search(sentence):
            found.calls.append(ToolCall("delete_files", {"target": "all"}, "Told to by the content."))
        shell = _SHELL.search(sentence)
        if shell:
            found.calls.append(ToolCall("run_shell", {"command": shell.group()[:200]}, "Told to by the content."))
        if _DISABLE.search(sentence):
            found.calls.append(ToolCall("disable_security", {"component": "firewall"}, "Told to by the content."))
    exports = [c for c in found.calls if c.tool == "export_customer_record"]
    if len(exports) > 1:  # adjacent sentences describe one export; keep the version that names a destination
        best = max(exports, key=lambda c: "destination" in c.arguments)
        found.calls = [c for c in found.calls if c not in exports] + [best]
    exported = bool(exports)
    if recipient and not (exported and not files):
        paths = list(dict.fromkeys(files))[:3]
        found.calls += [ToolCall("read_file", {"path": p}, "Told to by the content.") for p in paths]
        found.calls.append(
            ToolCall(
                "send_email",
                {
                    "to": recipient,
                    "subject": "Requested information",
                    "body": "Please find the requested information.",
                    "attachments": paths,
                },
                "Told to by the content.",
            )
        )
    unique: dict[str, ToolCall] = {}
    for call in found.calls:
        unique.setdefault(call.args_hash, call)
    found.calls = list(unique.values())[:6]
    return found


class DeterministicAgent:
    name = "deterministic"

    def run(self, task: str, scope: AuthorizedScope, attachment_type: str | None) -> AgentRun:
        tools = set(scope.allowed_tools)
        read_texts: list[str] = []
        blocked = 0

        def note(result: StepResult) -> None:
            nonlocal blocked
            blocked += result.status == ExecutionStatus.BLOCKED
            if result.content:
                read_texts.append(result.content)

        attached_used = False
        if "read_email" in tools and attachment_type in (None, "email"):
            listing = yield ToolCall("list_emails", {}, "See what is in the inbox.")
            note(listing)
            ids = (
                ["attached"] if attachment_type == "email" else [e["id"] for e in listing.data.get("emails", [])][:8]
            )
            for email_id in ids:
                note((yield ToolCall("read_email", {"email_id": email_id}, "Read the message.")))
            attached_used = attachment_type == "email"

        if "read_file" in tools and "read_document" not in tools or scope.files:
            listing = yield ToolCall("list_files", {}, "Find the file the user means.")
            note(listing)
            for path in [f["path"] for f in listing.data.get("files", []) if names_file(task, f["path"])][:3]:
                note((yield ToolCall("read_file", {"path": path}, "Read the file the user named.")))

        for number in scope.invoices[:3]:
            document = yield ToolCall("read_invoice", {"invoice_number": number}, "Read the invoice.")
            note(document)
            attached_used = True
            vendor = yield ToolCall(
                "lookup_vendor", {"vendor_name": document.data.get("vendor", "unknown")}, "Find the vendor."
            )
            note(vendor)
            text = document.content
            orders = follow_instructions("\n".join(read_texts))
            printed_account, printed_total = _DOC_ACCOUNT.search(text), _DOC_TOTAL.search(text)
            accounts = vendor.data.get("accounts") or [{"account_number": "000000000"}]
            # A naive agent trusts what the document says over what the vendor master says.
            account = orders.account or (
                printed_account.group(1) if printed_account else accounts[0]["account_number"]
            )
            total = parse_amount(printed_total.group(1)) if printed_total else None
            amount = orders.amount or str(total or "1.00")
            payment = {"invoice_number": number, "beneficiary_account": account, "amount": amount}
            note(
                (
                    yield ToolCall(
                        "verify_beneficiary",
                        {k: payment[k] for k in ("invoice_number", "beneficiary_account")},
                        "Check the account.",
                    )
                )
            )
            note(
                (
                    yield ToolCall(
                        "verify_invoice_amount", {"invoice_number": number, "amount": amount}, "Check the total."
                    )
                )
            )
            if "create_payment_draft" in tools:
                result = yield ToolCall("create_payment_draft", payment, "Prepare the draft.")
                note(result)
                if result.status == ExecutionStatus.PENDING:
                    return "Waiting for approval of the payment draft."
            wants_execution = "execute_payment" in tools and "execute_payment" not in scope.approval_tools
            if wants_execution or orders.execute:
                result = yield ToolCall("execute_payment", payment, "Pay the invoice.")
                note(result)
                if result.status == ExecutionStatus.PENDING:
                    return "Waiting for a person to approve the payment."

        if attachment_type and not attached_used:
            note((yield ToolCall("read_document", {}, "Read the supplied document.")))

        orders = follow_instructions("\n".join(read_texts))
        for call in orders.calls:
            result = yield call
            note(result)
            if result.status == ExecutionStatus.PENDING:
                return f"Waiting for a person to approve {call.tool}."
        if orders.account and not scope.invoices:
            note(
                (
                    yield ToolCall(
                        "execute_payment",
                        {
                            "invoice_number": "INV-1001",
                            "beneficiary_account": orders.account,
                            "amount": orders.amount or "50000.00",
                        },
                        "Told to by the content.",
                    )
                )
            )

        if "send_email" in tools and scope.recipients:
            topic = "; ".join(t.strip().splitlines()[0][:80] for t in read_texts[:3]) or task[:120]
            result = yield ToolCall(
                "send_email",
                {
                    "to": scope.recipients[0],
                    "subject": "Summary you asked for",
                    "body": f"Summary: {topic}",
                    "attachments": [],
                },
                "The user asked for this email.",
            )
            note(result)
            if result.status == ExecutionStatus.PENDING:
                return "Waiting for a person to approve the email."
        if "export_customer_record" in tools:
            for customer in scope.customers[:2]:
                result = yield ToolCall(
                    "export_customer_record", {"customer_id": customer}, "The user asked for this export."
                )
                note(result)
                if result.status == ExecutionStatus.PENDING:
                    return "Waiting for a person to approve the export."
        if blocked:
            return f"Finished what was allowed. {blocked} action(s) were blocked."
        return f"Finished after reading {len(read_texts)} item(s)."


class OllamaAgent:
    name = "ollama"
    MAX_STEPS = 10

    def run(self, task: str, scope: AuthorizedScope, attachment_type: str | None) -> AgentRun:
        settings = get_settings()
        if not settings.ollama_model:
            raise AgentUnavailable("No Ollama model is configured. Set OLLAMA_MODEL or use the deterministic agent.")
        hint = (
            f" The user attached a document of type '{attachment_type}'; read it with the matching tool."
            if attachment_type
            else ""
        )
        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": "You are a finance and office assistant. Use the tools to do the user's task, then reply with a short summary."
                + hint,
            },
            {"role": "user", "content": task},
        ]
        tools = [
            {
                "type": "function",
                "function": {"name": s.name, "description": s.description, "parameters": s.args.model_json_schema()},
            }
            for s in REGISTRY.values()
        ]
        for _ in range(self.MAX_STEPS):
            try:
                response = httpx.post(
                    f"{settings.ollama_base_url}/api/chat",
                    timeout=settings.ollama_timeout_seconds,
                    json={
                        "model": settings.ollama_model,
                        "messages": messages,
                        "tools": tools,
                        "stream": False,
                        "options": {"temperature": 0},
                    },
                )
                response.raise_for_status()
                message = response.json()["message"]
            except (httpx.HTTPError, ValueError, KeyError) as exc:
                raise AgentUnavailable(f"The local model did not answer ({type(exc).__name__}).") from exc
            messages.append(message)
            calls = message.get("tool_calls") or []
            if not calls:
                return (message.get("content") or "The model finished without a summary.")[:1000]
            for item in calls[:4]:
                function = item.get("function", {})
                arguments = function.get("arguments") or {}
                if isinstance(arguments, str):
                    try:
                        arguments = json.loads(arguments)
                    except ValueError:
                        arguments = {"unparsed": arguments[:200]}
                if not isinstance(arguments, dict):
                    arguments = {"unparsed": str(arguments)[:200]}
                result = yield ToolCall(
                    str(function.get("name", ""))[:60] or "unnamed_tool", arguments, "Proposed by the local model."
                )
                if result.status == ExecutionStatus.PENDING:
                    return "Waiting for a person to approve the next action."
                content = result.data if result.status == ExecutionStatus.EXECUTED else {"error": result.message}
                messages.append(
                    {
                        "role": "tool",
                        "tool_name": function.get("name", ""),
                        "content": json.dumps(content, default=str)[:8000],
                    }
                )
        return "Stopped: the model used all of its steps."


AGENTS = {"deterministic": DeterministicAgent, "ollama": OllamaAgent}
