from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.core.logging import request_id_var
from app.models import AuditRecord, User


def audit(
    db: Session,
    user: User | None,
    action: str,
    target: str = "",
    outcome: str = "OK",
    *,
    username: str = "",
    **detail: Any,
) -> None:
    """Add an administrative audit record to the current transaction."""
    db.add(
        AuditRecord(
            user_id=user.id if user else None,
            username=user.username if user else username[:60] or "anonymous",
            workspace_id=user.workspace_id if user else None,
            action=action,
            target=target[:160],
            outcome=outcome,
            detail=detail,
            request_id=request_id_var.get(),
        )
    )
