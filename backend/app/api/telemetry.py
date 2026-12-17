"""Stats, pipeline health metrics, and benchmark-reader endpoints."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends

from app.api.deps import get_session_manager
from app.core.session_manager import SessionManager
from app.schemas.api import MetricsResponse, StatsResponse

router = APIRouter(prefix="/api", tags=["telemetry"])

_BENCHMARK_CANDIDATE_PATHS = (
    Path("docs/benchmark.json"),
    Path("docs/benchmark/latest.json"),
)


@router.get("/stats", response_model=StatsResponse)
def get_stats(
    manager: Annotated[SessionManager, Depends(get_session_manager)],
    session_id: str | None = None,
) -> StatsResponse:
    """Return traffic summary, protocol mix, severity counts, and top talkers."""
    return manager.get_stats(session_id=session_id)


@router.get("/metrics", response_model=MetricsResponse)
def get_metrics(
    manager: Annotated[SessionManager, Depends(get_session_manager)],
    session_id: str | None = None,
) -> MetricsResponse:
    """Return queue depth, drops, backpressure, throughput, latency percentiles, and RSS."""
    return manager.get_metrics(session_id=session_id)


@router.get("/benchmark")
def get_latest_benchmark() -> dict[str, Any]:
    """Read generated docs/benchmark JSON only if it exists on disk (never fabricate)."""
    for candidate in _BENCHMARK_CANDIDATE_PATHS:
        if candidate.is_file():
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
                return {"available": True, "source": str(candidate), "data": data}
            except Exception:
                return {"available": False, "source": str(candidate), "data": None}
    return {"available": False, "source": None, "data": None}
