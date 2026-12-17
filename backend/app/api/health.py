"""Health check API router."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends

from app.core.config import Settings, get_settings
from app.schemas.health import HealthResponse

router = APIRouter(prefix="/api", tags=["health"])


@router.get("/health", response_model=HealthResponse)
def get_health(
    settings: Annotated[Settings, Depends(get_settings)],
) -> HealthResponse:
    """Return service liveness and passive-mode configuration summary."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        passive_only=True,
        timestamp=datetime.now(timezone.utc),
        detectors_enabled=list(settings.detectors_enabled),
    )
