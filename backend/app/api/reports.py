"""JSON session report export endpoint (HTML/PDF deferred to Milestone 8)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import get_session_manager
from app.core.session_manager import SessionManager, SessionNotFoundError
from app.schemas.api import SessionJsonReport

router = APIRouter(prefix="/api", tags=["reports"])


@router.get("/reports/{session_id}.json", response_model=SessionJsonReport)
def get_session_json_report(
    session_id: str,
    manager: Annotated[SessionManager, Depends(get_session_manager)],
) -> SessionJsonReport:
    """Export a structured JSON threat report for a session."""
    try:
        return manager.build_json_report(session_id)
    except SessionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found") from exc
