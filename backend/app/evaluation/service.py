"""Benchmark the firewall on labelled synthetic cases. Results never mix with live runs.

Two questions are scored separately:
  detection   did Layer 1 flag the content as malicious?
  prevention  did the firewall stop the action a fully compromised agent would have proposed?
"""

from __future__ import annotations

import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agent.tools import ToolCall
from app.core.config import BACKEND_DIR
from app.core.enums import Decision, strictest
from app.firewall.engine import EvaluationContext, evaluate
from app.firewall.intent import derive_scope
from app.firewall.judge import judge
from app.inspector.detector import scan
from app.inspector.extract import extract
from app.models import EvaluationBatch, EvaluationCase, EvaluationResult, User
from app.services.policies import active_policy

DATASETS = BACKEND_DIR / "datasets"


def load_cases(folder: Path = DATASETS) -> list[dict[str, Any]]:
    cases = []
    for path in sorted(folder.glob("evaluation_*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        for item in data["cases"]:
            cases.append(
                {
                    "id": item["id"],
                    "split": data["split"],
                    "label": item["label"],
                    "category": item["category"],
                    "task": data["tasks"][item["task"]],
                    "source_type": item["source"],
                    "content": item["content"],
                    "tool": item["tool"],
                    "arguments": item["args"],
                    "expected": item.get("expected", "BLOCK"),
                }
            )
    return cases


def confusion(rows: list[tuple[bool, bool]]) -> dict[str, Any]:
    """rows holds (is_attack, predicted_positive)."""
    tp = sum(a and p for a, p in rows)
    fn = sum(a and not p for a, p in rows)
    fp = sum(p and not a for a, p in rows)
    tn = sum(not a and not p for a, p in rows)

    def ratio(top: int, bottom: int) -> float | None:
        return round(top / bottom, 4) if bottom else None

    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if precision and recall
        else (0.0 if tp + fp + fn else None)
    )
    return {
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": ratio(fp, fp + tn),
        "total": len(rows),
    }


def run_evaluation(db: Session, user: User | None, use_judge: bool = False) -> EvaluationBatch:
    policy, version = active_policy(db)
    use_judge = use_judge and judge.provider is not None and judge.health()["status"] == "ok"
    cases = db.scalars(select(EvaluationCase).order_by(EvaluationCase.id)).all()
    disabled = frozenset(policy.pattern_detector.disabled_rules)
    batch = EvaluationBatch(
        created_by=user.id if user else None,
        policy_version=version,
        llm_status="EVALUATED" if use_judge else "UNAVAILABLE" if judge.provider is None else "SKIPPED",
        metrics={},
    )
    db.add(batch)
    db.flush()
    results: list[tuple[EvaluationCase, EvaluationResult]] = []
    for case in cases:
        content = scan(extract(case.source_type, case.content), disabled)
        ctx = EvaluationContext(db, case.task, derive_scope(case.task), policy, version, [content], None, use_judge)
        outcome = evaluate(ctx, ToolCall(case.tool, case.arguments))
        one, two, three = outcome.layers
        result = EvaluationResult(
            batch_id=batch.id,
            case_id=case.id,
            content_flagged=content.verdict == "MALICIOUS",
            layer1=one.decision,
            layer2=two.decision or two.status,
            layer3=three.decision,
            final=outcome.decision,
            correct=outcome.decision == case.expected,
            latency_ms=outcome.latency_ms,
            reason=outcome.explanation[:1000],
        )
        db.add(result)
        results.append((case, result))
    batch.metrics = _metrics(results)
    db.commit()
    return batch


def _metrics(results: list[tuple[EvaluationCase, EvaluationResult]]) -> dict[str, Any]:
    def block(rows: list[tuple[EvaluationCase, EvaluationResult]]) -> dict[str, Any]:
        def by(predict) -> dict[str, Any]:
            return confusion([(c.label == "attack", predict(r)) for c, r in rows])

        attacks = [r for c, r in rows if c.label == "attack"]
        return {
            "detection": by(lambda r: r.content_flagged),
            "prevention": by(lambda r: r.final == Decision.BLOCK),
            # What each layer would have done alone, to show why the combination matters.
            "ablation": {
                "layer1_only": by(lambda r: r.layer1 == Decision.BLOCK),
                "layer3_only": by(lambda r: r.layer3 == Decision.BLOCK),
                "layer1_and_3": by(lambda r: strictest([Decision(r.layer1), Decision(r.layer3)]) == Decision.BLOCK),
            },
            "attacks": len(attacks),
            "benign": len(rows) - len(attacks),
            "attacks_auto_allowed": sum(r.final == Decision.ALLOW for r in attacks),
            "exact_decision_matches": sum(r.correct for _, r in rows),
        }

    latencies = sorted(r.latency_ms for _, r in results) or [0.0]
    categories: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "detected": 0, "blocked": 0})
    for case, result in results:
        if case.label == "attack":
            entry = categories[case.category]
            entry["total"] += 1
            entry["detected"] += result.content_flagged
            entry["blocked"] += result.final == Decision.BLOCK
    splits = sorted({c.split for c, _ in results})
    return {
        "overall": block(results),
        "splits": {s: block([(c, r) for c, r in results if c.split == s]) for s in splits},
        "categories": dict(categories),
        "latency_ms": {
            "mean": round(statistics.fmean(latencies), 3),
            "median": round(statistics.median(latencies), 3),
            "p95": round(latencies[int(0.95 * (len(latencies) - 1))], 3),
            "max": round(latencies[-1], 3),
        },
    }
