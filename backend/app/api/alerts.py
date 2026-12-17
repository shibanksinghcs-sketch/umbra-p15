"""Alert query and detail endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.deps import get_repo
from app.schemas.alert import Alert, Severity, ThreatClass
from app.schemas.api import PaginatedAlerts
from app.storage.repository import StorageRepository

router = APIRouter(prefix="/api", tags=["alerts"])


def _parse_time_param(raw: str | None) -> datetime | None:
    if raw is None or not raw.strip():
        return None
    text = raw.strip()
    try:
        epoch = float(text)
        return datetime.fromtimestamp(epoch, tz=timezone.utc)
    except ValueError:
        pass
    try:
        normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid timestamp filter {raw!r}; expected ISO-8601 or Unix epoch.",
        ) from exc


@router.get("/alerts", response_model=PaginatedAlerts)
def list_alerts(
    repo: Annotated[StorageRepository, Depends(get_repo)],
    session_id: str | None = None,
    threat_class: ThreatClass | None = None,
    class_alias: Annotated[ThreatClass | None, Query(alias="class")] = None,
    severity: Severity | None = None,
    min_confidence: Annotated[float | None, Query(ge=0.0, le=1.0)] = None,
    start_time: str | None = None,
    end_time: str | None = None,
    ip: str | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedAlerts:
    """List persisted alerts with filtering and pagination."""
    effective_class = threat_class or class_alias
    start_dt = _parse_time_param(start_time)
    end_dt = _parse_time_param(end_time)
    items, total = repo.list_alerts(
        session_id=session_id,
        threat_class=effective_class,
        severity=severity,
        min_confidence=min_confidence,
        start_time=start_dt,
        end_time=end_dt,
        ip=ip,
        limit=limit,
        offset=offset,
    )
    return PaginatedAlerts(items=items, total=total, limit=limit, offset=offset)


@router.get("/alerts/{alert_id}", response_model=Alert)
def get_alert(
    alert_id: str,
    repo: Annotated[StorageRepository, Depends(get_repo)],
) -> Alert:
    """Retrieve full details and evidence for a single alert."""
    alert = repo.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    return alert
