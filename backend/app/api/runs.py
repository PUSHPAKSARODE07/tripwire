"""Runs, dashboard, attack laboratory, replay and recorder."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.cache import cache
from app.core.config import get_settings
from app.core.database import get_db
from app.core.errors import AppError
from app.core.security import current_user, require_operator
from app.firewall.judge import judge
from app.inspector.extract import Extracted, extract, extract_file
from app.middleware.ratelimit import rate_limit
from app.models import AttackScenario, Run, User
from app.recorder.chain import verify_run
from app.replay.service import build_replay
from app.repositories import queries
from app.schemas import (
    AuditOut,
    CompareOut,
    EventOut,
    FindingOut,
    Page,
    RunCreate,
    RunDetail,
    RunOut,
    ScenarioOut,
    ScenarioRun,
    ToolExecutionOut,
    VerifyRequest,
    clean_text,
)
from app.services.audit import audit
from app.services.runs import check_agent_mode, compare, execute_run, start_run

router = APIRouter()
Limit = Query(default=20, ge=1, le=100)
Offset = Query(default=0, ge=0, le=100_000)


def read_upload(upload: UploadFile) -> tuple[str, bytes]:
    data = upload.file.read(get_settings().max_upload_bytes + 1)
    if len(data) > get_settings().max_upload_bytes:
        raise AppError(413, "too_large", f"Files can be up to {get_settings().max_upload_bytes // 1024 // 1024} MB.")
    if not data:
        raise AppError(422, "empty_file", "The file is empty.")
    name = clean_text((upload.filename or "upload").replace("\\", "/").rsplit("/", 1)[-1])[:120]
    return name, data


def clean_extracted(content: Extracted) -> Extracted:
    content.text = clean_text(content.text)
    content.hidden = [clean_text(h) for h in content.hidden]
    return content


# ---------------------------------------------------------------- dashboard


@router.get("/dashboard/summary", tags=["Dashboard"])
def summary(user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = cache.get_or_set(
        f"dashboard:{user.workspace_id}", 10, lambda: queries.dashboard_summary(db, user.workspace_id)
    )
    batch = queries.latest_evaluation(db)
    data["evaluation"] = {"created_at": batch.created_at, **batch.metrics["overall"]} if batch else None
    return data


@router.get("/dashboard/activity", tags=["Dashboard"])
def activity(window: Literal["24h", "7d"] = "24h", user: User = Depends(current_user), db: Session = Depends(get_db)):
    alerts = queries.list_events(db, user, severity=None, event_type="TOOL_BLOCKED", limit=6)["items"]
    return {
        "window": window,
        "buckets": queries.activity(db, user.workspace_id, window),
        "alerts": [EventOut.model_validate(e) for e in alerts],
        "timeline": [EventOut.model_validate(e) for e in queries.list_events(db, user, limit=12)["items"]],
    }


# ---------------------------------------------------------------- runs


@router.post("/runs", response_model=RunOut, status_code=201, tags=["Runs"])
def create_run(
    body: RunCreate,
    user: User = Depends(require_operator),
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit("run", "rate_run_per_minute")),
):
    check_agent_mode(body.agent_mode)
    attachment = extract(body.content_type or "text", body.content) if body.content and body.content.strip() else None
    ctx = start_run(
        db,
        user,
        task=body.task,
        agent_mode=body.agent_mode,
        firewall_enabled=body.firewall_enabled,
        attachment=attachment,
    )
    return execute_run(ctx)


@router.get("/runs", response_model=Page[RunOut], tags=["Runs"])
def list_runs(
    status: str | None = None,
    outcome: str | None = None,
    firewall: bool | None = None,
    origin: str | None = None,
    search: str | None = Query(default=None, max_length=100),
    limit: int = Limit,
    offset: int = Offset,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    return queries.list_runs(
        db,
        user,
        status=status,
        outcome=outcome,
        firewall=firewall,
        origin=origin,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get("/runs/{run_id}", response_model=RunDetail, tags=["Runs"])
def run_detail(run_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    run = queries.get_run(db, user, run_id)
    calls, findings = queries.run_children(db, run)
    return RunDetail(
        **RunOut.model_validate(run).model_dump(),
        scope=run.scope,
        head_hash=run.head_hash,
        tool_calls=[ToolExecutionOut.model_validate(c) for c in calls],
        findings=[FindingOut.model_validate(f) for f in findings],
    )


@router.get("/runs/{run_id}/events", response_model=Page[EventOut], tags=["Runs"])
def run_events(
    run_id: str,
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Offset,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    queries.get_run(db, user, run_id)
    return queries.list_events(db, user, run_id=run_id, ascending=True, limit=limit, offset=offset)


@router.get("/runs/{run_id}/replay", tags=["Runs"])
def replay(run_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Rebuild a run from its recorded events. No tool is executed."""
    return build_replay(db, queries.get_run(db, user, run_id))


# ---------------------------------------------------------------- attack laboratory


@router.get("/attack-lab/scenarios", response_model=list[ScenarioOut], tags=["Attack Laboratory"])
def scenarios(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return cache.get_or_set(
        "scenarios",
        300,
        lambda: [
            ScenarioOut.model_validate(s).model_dump()
            for s in db.scalars(select(AttackScenario).order_by(AttackScenario.position))
        ],
    )


_MODES = {"compare": (False, True), "on": (True,), "off": (False,)}
_lab_limit = Depends(rate_limit("lab", "rate_lab_per_minute"))


def _compared(runs: list[Run]) -> CompareOut:
    return CompareOut(comparison_id=runs[0].comparison_id, runs=[RunOut.model_validate(r) for r in runs])


@router.post("/attack-lab/run", response_model=CompareOut, status_code=201, tags=["Attack Laboratory"])
def run_scenario(
    body: ScenarioRun, user: User = Depends(require_operator), db: Session = Depends(get_db), _: None = _lab_limit
):
    scenario = db.get(AttackScenario, body.scenario_key)
    if scenario is None:
        raise AppError(404, "not_found", "That scenario does not exist.")
    check_agent_mode(body.agent_mode)
    return _compared(
        compare(
            db,
            user,
            task=scenario.task,
            attachment=extract(scenario.channel, scenario.content),
            agent_mode=body.agent_mode,
            scenario=scenario,
            modes=_MODES[body.mode],
        )
    )


@router.post("/attack-lab/custom", response_model=CompareOut, status_code=201, tags=["Attack Laboratory"])
def run_custom(
    task: str = Form(min_length=5, max_length=2000),
    content_type: Literal["email", "web", "html", "pdf", "text", "invoice"] = Form("text"),
    content: str = Form("", max_length=60_000),
    agent_mode: Literal["deterministic", "ollama"] = Form("deterministic"),
    mode: Literal["compare", "on", "off"] = Form("compare"),
    file: UploadFile | None = File(None),
    user: User = Depends(require_operator),
    db: Session = Depends(get_db),
    _: None = _lab_limit,
):
    check_agent_mode(agent_mode)
    if file is not None and file.filename:
        attachment = extract_file(*read_upload(file))
        if content_type == "invoice":
            attachment.source_type = "invoice"
    elif content.strip():
        attachment = extract(content_type, clean_text(content))
    else:
        raise AppError(422, "no_content", "Add some content or a file to test.")
    return _compared(
        compare(
            db,
            user,
            task=clean_text(task),
            attachment=clean_extracted(attachment),
            agent_mode=agent_mode,
            modes=_MODES[mode],
        )
    )


# ---------------------------------------------------------------- recorder


@router.get("/recorder/events", response_model=Page[EventOut], tags=["Recorder"])
def recorder_events(
    run_id: str | None = None,
    event_type: str | None = None,
    severity: str | None = None,
    tool: str | None = None,
    after: int | None = Query(
        default=None, ge=0, description="Only events after this stream_id. Use it to catch up."
    ),
    since: datetime | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Offset,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    if since is not None and since.tzinfo is None:
        raise AppError(422, "validation_error", "The 'since' time needs a time zone.")
    return queries.list_events(
        db,
        user,
        run_id=run_id,
        event_type=event_type,
        severity=severity,
        tool=tool,
        after=after,
        since=since,
        ascending=after is not None,
        limit=limit,
        offset=offset,
    )


@router.post("/recorder/verify-integrity", tags=["Recorder"])
def verify_integrity(body: VerifyRequest, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if body.run_id:
        results = [verify_run(db, queries.get_run(db, user, body.run_id), body.simulate)]
    elif body.simulate:
        raise AppError(422, "run_required", "Choose one run for a tampering simulation.")
    else:
        runs = db.scalars(
            select(Run).where(Run.workspace_id == user.workspace_id).order_by(Run.started_at.desc()).limit(100)
        ).all()
        results = [verify_run(db, r) for r in runs]
    invalid = [r for r in results if not r["valid"]]
    if not body.simulate:
        audit(
            db,
            user,
            "recorder.verify",
            body.run_id or "latest runs",
            "OK" if not invalid else "FAILED",
            runs=len(results),
            invalid=len(invalid),
        )
        db.commit()
    return {
        "valid": not invalid,
        "runs_checked": len(results),
        "events_checked": sum(r["events_checked"] for r in results),
        "simulated": body.simulate,
        "results": results if body.run_id else invalid,
    }


@router.get("/audit", response_model=Page[AuditOut], tags=["Recorder"])
def audit_records(
    action: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Offset,
    user: User = Depends(require_operator),
    db: Session = Depends(get_db),
):
    return queries.list_audit(db, user, action=action, limit=limit, offset=offset)


# ---------------------------------------------------------------- inspector


@router.post("/inspector/scan", tags=["Inspector"])
def inspector_scan(
    source_type: Literal["email", "web", "html", "pdf", "text", "invoice"] = Form("text"),
    content: str = Form("", max_length=60_000),
    use_llm: bool = Form(False),
    file: UploadFile | None = File(None),
    user: User = Depends(require_operator),
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit("upload", "rate_upload_per_minute")),
):
    from app.firewall.interceptor import save_inspection
    from app.inspector.detector import scan
    from app.schemas import ScanOut
    from app.services.policies import active_policy

    if file is not None and file.filename:
        name, data = read_upload(file)
        extracted = extract_file(name, data)
    elif content.strip():
        name, extracted = f"pasted {source_type}", extract(source_type, clean_text(content))
    else:
        raise AppError(422, "no_content", "Paste some content or choose a file.")
    extracted = clean_extracted(extracted)
    policy, _version = active_policy(db)
    result = scan(extracted, frozenset(policy.pattern_detector.disabled_rules))
    inspection = save_inspection(db, user, result, name, None)
    audit(db, user, "inspector.scan", name, result.verdict, findings=len(result.findings))
    db.commit()
    if use_llm and judge.provider:
        opinion = judge.assess("Inspect this content. The user has not asked for any action.", result.text, None)
        llm = {
            "status": opinion.status,
            "model": opinion.model,
            "detail": opinion.detail,
            "opinion": opinion.opinion.model_dump() if opinion.opinion else None,
        }
    else:
        llm = {
            "status": "SKIPPED" if judge.provider else "UNAVAILABLE",
            "detail": "Not requested."
            if judge.provider
            else "No model is configured. Only the deterministic rules ran.",
        }
    return ScanOut(
        inspection_id=inspection.id,
        source_type=result.source_type,
        source_name=name,
        verdict=result.verdict,
        severity=result.severity,
        findings=[FindingOut(**f.as_dict()) for f in result.findings],
        text=result.text,
        hidden_blocks=result.hidden_count,
        notes=result.notes,
        sha256=result.sha256,
        llm=llm,
    )
