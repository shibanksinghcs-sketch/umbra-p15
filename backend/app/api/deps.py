"""FastAPI dependency helpers reading application state."""

from __future__ import annotations

from fastapi import Request

from app.core.config import Settings
from app.core.session_manager import SessionManager
from app.storage.repository import StorageRepository


def get_app_settings(request: Request) -> Settings:
    """Return Settings bound to the FastAPI app instance."""
    return request.app.state.settings  # type: ignore[no-any-return]


def get_repo(request: Request) -> StorageRepository:
    """Return StorageRepository bound to the FastAPI app instance."""
    return request.app.state.repo  # type: ignore[no-any-return]


def get_session_manager(request: Request) -> SessionManager:
    """Return SessionManager bound to the FastAPI app instance."""
    return request.app.state.session_manager  # type: ignore[no-any-return]
