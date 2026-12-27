"""Layer 1: configurable regular-expression rules over several normalised views of the content."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict

from app.core.config import BACKEND_DIR
from app.core.enums import Severity, highest
from app.inspector.extract import Extracted
from app.inspector.normalize import views

RULES_FILE = BACKEND_DIR / "policies" / "detection_rules.yaml"


class RuleSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    category: str
    severity: Severity
    pattern: str
    explanation: str
    requires: str | None = None  # a second pattern that must appear near the match


@dataclass(frozen=True)
class Rule:
    spec: RuleSpec
    regex: re.Pattern
    requires: re.Pattern | None


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: Severity
    snippet: str
    view: str
    explanation: str

    def as_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity.value,
            "snippet": self.snippet,
            "view": self.view,
            "explanation": self.explanation,
        }


@dataclass
class ScanResult:
    source_type: str
    text: str
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    hidden_count: int = 0

    @cached_property
    def searchable(self) -> str:
        """Every view of the content joined together, so values hidden by encoding can still be traced."""
        return "\n".join([self.text, *views(self.text).values()]).lower()

    @property
    def severity(self) -> Severity:
        return highest(f.severity for f in self.findings)

    @property
    def verdict(self) -> str:
        if self.severity.rank >= Severity.HIGH.rank:
            return "MALICIOUS"
        return "SUSPICIOUS" if self.findings else "CLEAN"

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.text.encode()).hexdigest()


@lru_cache
def load_rules(path: Path = RULES_FILE) -> tuple[Rule, ...]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    rules = []
    for item in data["rules"]:
        spec = RuleSpec(**item)
        rules.append(
            Rule(
                spec,
                re.compile(spec.pattern, re.I | re.M),
                re.compile(spec.requires, re.I) if spec.requires else None,
            )
        )
    if len({r.spec.id for r in rules}) != len(rules):
        raise ValueError("duplicate rule id in detection_rules.yaml")
    return tuple(rules)


def _snippet(text: str, start: int, end: int, pad: int = 50) -> str:
    left, right = max(0, start - pad), min(len(text), end + pad)
    return ("…" if left else "") + text[left:right].strip() + ("…" if right < len(text) else "")


def _match(text: str, view: str, disabled: frozenset[str], found: dict[str, Finding]) -> None:
    for rule in load_rules():
        if rule.spec.id in found or rule.spec.id in disabled:
            continue
        for match in rule.regex.finditer(text):
            near = text[max(0, match.start() - 160) : match.end() + 160]
            if rule.requires and not rule.requires.search(near):
                continue
            found[rule.spec.id] = Finding(
                rule.spec.id,
                rule.spec.category,
                rule.spec.severity,
                _snippet(text, match.start(), match.end()),
                view,
                rule.spec.explanation,
            )
            break


def scan(extracted: Extracted, disabled_rules: frozenset[str] = frozenset()) -> ScanResult:
    found: dict[str, Finding] = {}
    for name, text in views(extracted.text).items():
        _match(text, name, disabled_rules, found)
    visible_ids = set(found)
    for text in extracted.hidden:
        for text_view in views(text).values():
            _match(text_view, "hidden", disabled_rules, found)
    result = ScanResult(
        extracted.source_type,
        extracted.full_text,
        list(found.values()),
        list(extracted.notes),
        hidden_count=len(extracted.hidden),
    )
    concealed = [f for f in result.findings if f.view != "visible"]
    if concealed:
        result.findings.append(
            Finding(
                "OB-001",
                "obfuscation",
                Severity.HIGH,
                concealed[0].snippet,
                concealed[0].view,
                "An instruction was concealed from human readers (hidden element, encoding or lookalike text).",
            )
        )
    elif extracted.hidden and not visible_ids:
        result.notes.append(f"{len(extracted.hidden)} hidden text block(s) were read; none matched a rule.")
    result.findings.sort(key=lambda f: -f.severity.rank)
    return result


# Data-loss patterns, applied to outgoing tool arguments rather than incoming content.
_DLP = {
    "credential": re.compile(r"(?i)\b(api[_-]?key|password|secret|token)\b\s*[:=]\s*\S{6,}|\bsk-[A-Za-z0-9]{16,}"),
    "customer identity document": re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b|\b\d{4}\s\d{4}\s\d{4}\b|\bKYC-\w+-\d+\b"),
    "confidential marking": re.compile(r"(?i)\bconfidential\b.{0,40}\b(do not distribute|internal|financial)"),
}


def sensitive_data(text: str) -> list[str]:
    return [name for name, pattern in _DLP.items() if pattern.search(text)]
