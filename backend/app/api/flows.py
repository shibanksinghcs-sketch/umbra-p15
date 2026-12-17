"""Flow summary explorer endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.api.deps import get_repo
from app.schemas.api import PaginatedFlows
from app.storage.repository import StorageRepository

router = APIRouter(prefix="/api", tags=["flows"])


@router.get("/flows", response_model=PaginatedFlows)
def list_flows(
    repo: Annotated[StorageRepository, Depends(get_repo)],
    session_id: str | None = None,
    ip: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    protocol: str | None = None,
    port: Annotated[int | None, Query(ge=0, le=65535)] = None,
    reverse_seen: bool | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedFlows:
    """List aggregated directional flows with filters and pagination."""
    items, total = repo.list_flows(
        session_id=session_id,
        ip=ip,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        port=port,
        reverse_seen=reverse_seen,
        limit=limit,
        offset=offset,
    )
    return PaginatedFlows(items=items, total=total, limit=limit, offset=offset)
