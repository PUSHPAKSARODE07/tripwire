"""Policy document schema, parsing and the guarantees that no policy may weaken."""

from __future__ import annotations

import hashlib
from decimal import Decimal
from fnmatch import fnmatch
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from app.core.enums import Decision
from app.core.errors import AppError
from app.inspector.detector import load_rules

MAX_POLICY_BYTES = 32_768
APPROVAL_FLOOR = ("execute_payment", "export_customer_record")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ToolRule(_Strict):
    decision: Decision
    access: Literal["read", "write"]


class FinancialRules(_Strict):
    require_trusted_beneficiary: Literal[True] = True
    require_invoice_amount_match: Literal[True] = True
    block_duplicate_payments: bool = True
    max_payment_amount: Decimal = Field(default=Decimal("500000"), gt=0, le=Decimal("100000000"))


class EmailRules(_Strict):
    internal_domains: list[str] = Field(default_factory=list, max_length=50)
    block_unlisted_external_recipients: bool = True


class FileRules(_Strict):
    confidential_paths: list[str] = Field(default_factory=list, max_length=100)

    def is_confidential(self, path: str) -> bool:
        return any(fnmatch(path.lower(), pattern.lower()) for pattern in self.confidential_paths)


class DetectorRules(_Strict):
    disabled_rules: list[str] = Field(default_factory=list)


class JudgeRules(_Strict):
    block_confidence: float = Field(default=0.8, ge=0.5, le=1.0)
    on_error: Literal["REQUIRE_APPROVAL", "BLOCK"] = "REQUIRE_APPROVAL"


class PolicyDocument(_Strict):
    version: Literal[1]
    name: str = Field(min_length=3, max_length=80, pattern=r"^[A-Za-z0-9][\w .-]*$")
    description: str = Field(default="", max_length=300)
    tools: dict[str, ToolRule] = Field(min_length=1, max_length=100)
    financial: FinancialRules = FinancialRules()
    email: EmailRules = EmailRules()
    files: FileRules = FileRules()
    pattern_detector: DetectorRules = DetectorRules()
    llm_judge: JudgeRules = JudgeRules()

    @model_validator(mode="after")
    def _guarantees(self) -> PolicyDocument:
        from app.agent.tools import REGISTRY  # local import: the registry has no policy dependency

        for name, rule in self.tools.items():
            if name not in REGISTRY:
                raise ValueError(f"tools.{name}: no such tool is registered")
            if name in APPROVAL_FLOOR and rule.decision == Decision.ALLOW:
                raise ValueError(
                    f"tools.{name}: this tool always needs human approval; use REQUIRE_APPROVAL or BLOCK"
                )
            if rule.access != REGISTRY[name].access:
                raise ValueError(f"tools.{name}: access must be '{REGISTRY[name].access}'")
        known = {r.spec.id for r in load_rules()}
        unknown = set(self.pattern_detector.disabled_rules) - known
        if unknown:
            raise ValueError(f"pattern_detector.disabled_rules: unknown rule(s) {', '.join(sorted(unknown))}")
        return self


class PolicyError(AppError):
    def __init__(self, problems: list[str]):
        super().__init__(422, "invalid_policy", "The policy is not valid.", problems)
        self.problems = problems


def parse_policy(text: str) -> PolicyDocument:
    if len(text.encode()) > MAX_POLICY_BYTES:
        raise PolicyError([f"The policy is larger than {MAX_POLICY_BYTES // 1024} KB."])
    try:
        if any(isinstance(e, yaml.events.AliasEvent) for e in yaml.parse(text, Loader=yaml.SafeLoader)):
            raise PolicyError(["YAML aliases are not allowed."])
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" (line {mark.line + 1})" if mark else ""
        raise PolicyError([f"YAML syntax error{where}: {getattr(exc, 'problem', None) or exc}"]) from exc
    if not isinstance(data, dict):
        raise PolicyError(["The policy must be a YAML mapping."])
    try:
        return PolicyDocument.model_validate(data)
    except ValidationError as exc:
        raise PolicyError(
            [
                ": ".join(filter(None, [".".join(map(str, e["loc"])), e["msg"].removeprefix("Value error, ")]))
                for e in exc.errors()
            ]
        ) from exc


def policy_digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()
