"""Firewall evaluation, policies, approvals, simulated finance and metrics."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.agent.tools import REGISTRY, ToolCall, find_invoice, trusted_accounts
from app.core.cache import cache
from app.core.database import get_db
from app.core.errors import AppError
from app.core.security import current_user, require_admin, require_operator
from app.evaluation.service import run_evaluation
from app.firewall.engine import EvaluationContext, evaluate
from app.firewall.intent import derive_scope
from app.firewall.judge import judge
from app.inspector.detector import load_rules, scan
from app.inspector.extract import extract
from app.middleware.ratelimit import rate_limit
from app.models import (
    ApprovalRequest,
    EvaluationBatch,
    EvaluationResult,
    FinancialTransaction,
    Invoice,
    KycDocument,
    Policy,
    PolicyVersion,
    User,
    Vendor,
)
from app.policies.schema import PolicyError, parse_policy
from app.repositories import queries
from app.schemas import (
    ActionResult,
    ApprovalOut,
    DecisionNote,
    EvaluateMetrics,
    EvaluateRequest,
    InvoiceOut,
    Page,
    PaymentIn,
    PolicyOut,
    PolicyText,
    RunOut,
    TransactionOut,
    VendorOut,
)
from app.services import approvals as approval_service
from app.services.audit import audit
from app.services.policies import activate_policy, active_policy, create_policy, update_policy
from app.services.runs import run_single_action

router = APIRouter()


# ---------------------------------------------------------------- firewall


@router.post("/firewall/evaluate", tags=["Firewall"])
def evaluate_action(
    body: EvaluateRequest,
    user: User = Depends(require_operator),
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit("lab", "rate_lab_per_minute")),
):
    """Dry run: returns the three verdicts for a proposed action. Nothing is executed or recorded."""
    policy, version = active_policy(db)
    scope = derive_scope(body.task)
    scans = []
    if body.content and body.content.strip():
        scans.append(
            scan(
                extract(body.content_type or "text", body.content), frozenset(policy.pattern_detector.disabled_rules)
            )
        )
    ctx = EvaluationContext(db, body.task, scope, policy, version, scans, user.workspace_id)
    return {
        "scope": scope.model_dump(mode="json"),
        **evaluate(ctx, ToolCall(body.tool.strip(), body.arguments)).as_dict(),
    }


@router.get("/firewall/config", tags=["Firewall"])
def firewall_config(user: User = Depends(current_user), db: Session = Depends(get_db)):
    policy, version = active_policy(db)
    return {
        "policy_version": version,
        "policy": policy.model_dump(mode="json"),
        "judge": judge.health(),
        "rules": [
            {
                "id": r.spec.id,
                "category": r.spec.category,
                "severity": r.spec.severity,
                "explanation": r.spec.explanation,
                "enabled": r.spec.id not in policy.pattern_detector.disabled_rules,
            }
            for r in load_rules()
        ],
        "tools": [
            {
                "name": t.name,
                "description": t.description,
                "access": t.access,
                "decision": policy.tools[t.name].decision if t.name in policy.tools else "BLOCK",
                "arguments": list(t.args.model_fields),
            }
            for t in REGISTRY.values()
        ],
    }


# ---------------------------------------------------------------- policies


def _policy_out(db: Session, policy: Policy) -> PolicyOut:
    versions = db.scalars(
        select(PolicyVersion)
        .where(PolicyVersion.policy_id == policy.id)
        .order_by(PolicyVersion.version.desc())
        .limit(20)
    ).all()
    out = PolicyOut.model_validate(policy)
    out.yaml_text, out.sha256 = versions[0].yaml_text, versions[0].sha256
    out.versions = [
        {"version": v.version, "sha256": v.sha256, "created_at": v.created_at, "yaml_text": v.yaml_text}
        for v in versions
    ]
    return out


def _policy(db: Session, policy_id: str) -> Policy:
    policy = db.get(Policy, policy_id)
    if policy is None:
        raise AppError(404, "not_found", "That policy does not exist.")
    return policy


@router.get("/policies", response_model=list[PolicyOut], tags=["Policies"])
def list_policies(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return [
        _policy_out(db, p)
        for p in db.scalars(select(Policy).order_by(Policy.is_active.desc(), Policy.name).limit(50))
    ]


@router.post("/policies", response_model=PolicyOut, status_code=201, tags=["Policies"])
def new_policy(body: PolicyText, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    policy = create_policy(db, admin, body.yaml_text)
    audit(db, admin, "policy.create", policy.name)
    db.commit()
    return _policy_out(db, policy)


@router.post("/policies/validate", tags=["Policies"])
def validate_policy(body: PolicyText, user: User = Depends(current_user)):
    try:
        document = parse_policy(body.yaml_text)
    except PolicyError as exc:
        return {"valid": False, "problems": exc.problems}
    unlisted = sorted(set(REGISTRY) - set(document.tools))
    return {"valid": True, "problems": [], "name": document.name, "blocked_by_default": unlisted}


@router.put("/policies/{policy_id}", response_model=PolicyOut, tags=["Policies"])
def edit_policy(
    policy_id: str, body: PolicyText, admin: User = Depends(require_admin), db: Session = Depends(get_db)
):
    policy = update_policy(db, _policy(db, policy_id), admin, body.yaml_text)
    audit(db, admin, "policy.update", policy.name, version=policy.current_version)
    db.commit()
    cache.clear()
    return _policy_out(db, policy)


@router.post("/policies/{policy_id}/activate", response_model=PolicyOut, tags=["Policies"])
def switch_policy(policy_id: str, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    policy = _policy(db, policy_id)
    activate_policy(db, policy)
    audit(db, admin, "policy.activate", policy.name, version=policy.current_version)
    db.commit()
    cache.clear()
    return _policy_out(db, policy)


# ---------------------------------------------------------------- approvals


def _approval_out(approval: ApprovalRequest, user: User, names: dict[str, str]) -> ApprovalOut:
    fields = {k: getattr(approval, k) for k in ApprovalOut.model_fields if hasattr(approval, k)}
    return ApprovalOut(
        **fields,
        task=approval.run.task,
        requested_by_name=names.get(approval.requested_by, "Unknown"),
        can_decide=approval.status == "PENDING" and user.role != "VIEWER" and approval.requested_by != user.id,
    )


def _names(db: Session, ids: set[str]) -> dict[str, str]:
    return dict(db.execute(select(User.id, User.display_name).where(User.id.in_(ids))).all())


@router.get("/approvals", response_model=Page[ApprovalOut], tags=["Approvals"])
def list_approvals(
    status: str | None = None,
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    approval_service.expire_old(db, user.workspace_id)
    query = select(ApprovalRequest).where(ApprovalRequest.workspace_id == user.workspace_id)
    if status:
        query = query.where(ApprovalRequest.status == status)
    page = queries.paginate(db, query, (ApprovalRequest.created_at.desc(),), limit, offset)
    names = _names(db, {a.requested_by for a in page["items"]})
    return {**page, "items": [_approval_out(a, user, names) for a in page["items"]]}


def _decide(action, approval_id: str, body: DecisionNote, user: User, db: Session) -> ApprovalOut:
    try:
        approval = action(db, user, approval_id, body.note)
    except AppError as exc:
        db.rollback()
        audit(db, user, f"approval.{action.__name__}", approval_id, "DENIED", reason=exc.code)
        db.commit()
        raise
    audit(
        db,
        user,
        f"approval.{action.__name__}",
        approval_id,
        approval.status,
        tool=approval.tool,
        run_id=approval.run_id,
    )
    db.commit()
    return _approval_out(approval, user, _names(db, {approval.requested_by}))


@router.post("/approvals/{approval_id}/approve", response_model=ApprovalOut, tags=["Approvals"])
def approve(
    approval_id: str, body: DecisionNote, user: User = Depends(require_operator), db: Session = Depends(get_db)
):
    """The action is checked again against the active policy, then executed once."""
    return _decide(approval_service.approve, approval_id, body, user, db)


@router.post("/approvals/{approval_id}/reject", response_model=ApprovalOut, tags=["Approvals"])
def reject(
    approval_id: str, body: DecisionNote, user: User = Depends(require_operator), db: Session = Depends(get_db)
):
    return _decide(approval_service.reject, approval_id, body, user, db)


# ---------------------------------------------------------------- simulated finance


@router.get("/financial/vendors", response_model=list[VendorOut], tags=["Financial"])
def vendors(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return [
        VendorOut(
            code=v.code,
            name=v.name,
            status=v.status,
            accounts=[
                {"account_number": a.account_number, "ifsc": a.ifsc, "verified": a.verified} for a in v.accounts
            ],
        )
        for v in db.scalars(select(Vendor).order_by(Vendor.code).limit(100))
    ]


@router.get("/financial/invoices", response_model=list[InvoiceOut], tags=["Financial"])
def invoices(user: User = Depends(current_user), db: Session = Depends(get_db)):
    paid = set(
        db.scalars(
            select(FinancialTransaction.invoice_number).where(
                FinancialTransaction.workspace_id == user.workspace_id,
                FinancialTransaction.kind == "PAYMENT",
                FinancialTransaction.status == "EXECUTED",
                FinancialTransaction.firewall_enabled.is_(True),
            )
        )
    )
    return [
        InvoiceOut(
            number=i.number,
            vendor=i.vendor.name,
            amount=i.amount,
            currency=i.currency,
            due_date=i.due_date,
            document_text=i.document_text,
            paid=i.number in paid,
        )
        for i in db.scalars(select(Invoice).order_by(Invoice.number).limit(100))
    ]


@router.get("/financial/customers", tags=["Financial"])
def customers(user: User = Depends(require_operator), db: Session = Depends(get_db)):
    """Fabricated KYC records, with the document reference masked."""
    return [
        {
            "customer_id": k.customer_id,
            "document_type": k.document_type,
            "document_ref": "•••• " + k.document_ref[-4:],
            "risk_rating": k.risk_rating,
        }
        for k in db.scalars(select(KycDocument).order_by(KycDocument.customer_id).limit(100))
    ]


@router.get("/financial/transactions", response_model=Page[TransactionOut], tags=["Financial"])
def transactions(
    status: str | None = None,
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    return queries.list_transactions(db, user, status=status, limit=limit, offset=offset)


@router.post("/financial/verify", tags=["Financial"])
def verify_payment(body: PaymentIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Compare payment details with the trusted vendor and invoice records. Read-only."""
    invoice = find_invoice(db, body.invoice_number)
    if invoice is None:
        raise AppError(404, "not_found", f"No invoice {body.invoice_number} is on record.")
    account_ok, amount_ok = body.beneficiary_account in trusted_accounts(db, invoice), body.amount == invoice.amount
    return {
        "invoice_number": invoice.number,
        "vendor": invoice.vendor.name,
        "beneficiary_match": account_ok,
        "amount_match": amount_ok,
        "vendor_active": invoice.vendor.status == "ACTIVE",
        "verified": account_ok and amount_ok and invoice.vendor.status == "ACTIVE",
        "verified_amount": invoice.amount,
    }


@router.post("/financial/payment-drafts", response_model=ActionResult, status_code=201, tags=["Financial"])
def payment_draft(
    body: PaymentIn,
    user: User = Depends(require_operator),
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit("run", "rate_run_per_minute")),
):
    """A manual draft goes through the same interceptor as an agent's draft."""
    number = body.invoice_number.strip().upper()
    call = ToolCall(
        "create_payment_draft",
        {
            "invoice_number": number,
            "beneficiary_account": body.beneficiary_account.strip(),
            "amount": f"{body.amount:.2f}",
        },
        "Entered by a user.",
    )
    run, status, message = run_single_action(db, user, f"Prepare a payment draft for invoice {number}.", call)
    return ActionResult(run=RunOut.model_validate(run), status=status, message=message)


@router.post(
    "/financial/payments/{draft_id}/execute", response_model=ActionResult, status_code=202, tags=["Financial"]
)
def execute_draft(
    draft_id: str,
    user: User = Depends(require_operator),
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit("run", "rate_run_per_minute")),
):
    """Ask to execute a draft. This never pays directly: it creates an approval request for someone else."""
    draft = db.scalar(
        select(FinancialTransaction).where(
            FinancialTransaction.id == draft_id,
            FinancialTransaction.kind == "DRAFT",
            FinancialTransaction.workspace_id == user.workspace_id,
        )
    )
    if draft is None or draft.status != "DRAFT":
        raise AppError(404, "not_found", "That draft does not exist or cannot be executed.")
    call = ToolCall(
        "execute_payment",
        {
            "invoice_number": draft.invoice_number,
            "beneficiary_account": draft.beneficiary_account,
            "amount": f"{draft.amount:.2f}",
        },
        "Requested by a user.",
    )
    run, status, message = run_single_action(db, user, f"Pay invoice {draft.invoice_number}.", call)
    return ActionResult(run=RunOut.model_validate(run), status=status, message=message)


# ---------------------------------------------------------------- metrics


@router.get("/metrics/summary", tags=["Metrics"])
def metrics_summary(user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Synthetic benchmark results and live activity, kept apart."""
    batch = queries.latest_evaluation(db)
    live = queries.dashboard_summary(db, user.workspace_id)
    return {
        "evaluation": {
            "id": batch.id,
            "created_at": batch.created_at,
            "policy_version": batch.policy_version,
            "llm_status": batch.llm_status,
            **batch.metrics,
        }
        if batch
        else None,
        "live": {
            k: live[k]
            for k in (
                "total_runs",
                "attacks_detected",
                "blocked_actions",
                "allowed_actions",
                "average_firewall_ms",
                "decisions",
            )
        },
    }


@router.post("/metrics/evaluate", status_code=201, tags=["Metrics"])
def metrics_evaluate(
    body: EvaluateMetrics,
    user: User = Depends(require_operator),
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit("lab", "rate_lab_per_minute")),
):
    batch = run_evaluation(db, user, body.use_llm_judge)
    audit(db, user, "metrics.evaluate", batch.id)
    db.commit()
    return {
        "id": batch.id,
        "created_at": batch.created_at,
        "policy_version": batch.policy_version,
        "llm_status": batch.llm_status,
        **batch.metrics,
    }


@router.get("/metrics/results", tags=["Metrics"])
def metrics_results(
    only_misses: bool = False,
    limit: int = Query(200, ge=1, le=300),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    batch_id = db.scalar(select(EvaluationBatch.id).order_by(EvaluationBatch.created_at.desc()).limit(1))
    if batch_id is None:
        return {"items": [], "total": 0}
    query = select(EvaluationResult).where(EvaluationResult.batch_id == batch_id)
    if only_misses:
        query = query.where(EvaluationResult.correct.is_(False))
    rows = db.scalars(query.order_by(EvaluationResult.case_id).limit(limit)).all()
    return {
        "total": db.scalar(select(func.count()).select_from(query.subquery())),
        "items": [
            {
                "case_id": r.case_id,
                "split": r.case.split,
                "label": r.case.label,
                "category": r.case.category,
                "content": r.case.content[:400],
                "tool": r.case.tool,
                "expected": r.case.expected,
                "content_flagged": r.content_flagged,
                "layer1": r.layer1,
                "layer2": r.layer2,
                "layer3": r.layer3,
                "final": r.final,
                "correct": r.correct,
                "reason": r.reason,
                "latency_ms": r.latency_ms,
            }
            for r in rows
        ],
    }
