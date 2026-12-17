"""Health endpoint response schema."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel


class HealthResponse(BaseModel):
    """Health check response payload."""

    status: str
    service: str
    version: str
    passive_only: bool
    timestamp: datetime
    detectors_enabled: list[str]
