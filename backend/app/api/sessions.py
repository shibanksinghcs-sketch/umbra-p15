"""Session management, capture upload validation, and sample listing endpoints."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile, status

from app.api.deps import get_app_settings, get_session_manager
from app.core.config import Settings
from app.core.session_manager import (
    InvalidSessionStateError,
    SessionManager,
    SessionNotFoundError,
)
from app.schemas.alert import DataOrigin
from app.schemas.api import (
    ReplaySpeedStr,
    SampleInfo,
    SessionCreateRequest,
    SessionRecord,
)

router = APIRouter(prefix="/api", tags=["sessions"])

_ALLOWED_EXTENSIONS = frozenset({".pcap", ".pcapng"})
_VALID_MAGIC_4B = frozenset(
    {
        b"\xd4\xc3\xb2\xa1",  # libpcap little-endian us
        b"\xa1\xb2\xc3\xd4",  # libpcap big-endian us
        b"\x4d\x3c\xb2\xa1",  # libpcap little-endian ns
        b"\xa1\xb2\x3c\x4d",  # libpcap big-endian ns
        b"\x0a\x0d\x0d\x0a",  # pcapng Section Header Block
    }
)
_CHUNK_SIZE = 65_536


async def _save_validated_upload(
    upload: UploadFile,
    *,
    upload_dir: Path,
    max_upload_mb: int,
) -> tuple[Path, str]:
    """Stream upload to disk enforcing extension, size limit, and PCAP/PCAPNG magic bytes."""
    raw_name = upload.filename or ""
    safe_display_name = Path(raw_name).name
    ext = Path(safe_display_name).suffix.lower()
    if ext not in _ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported file extension; only .pcap and .pcapng are allowed.",
        )

    upload_dir.mkdir(parents=True, exist_ok=True)
    dest_path = upload_dir / f"{uuid.uuid4().hex}{ext}"
    max_bytes = max_upload_mb * 1024 * 1024
    total_written = 0
    first_chunk_head = b""

    try:
        with dest_path.open("wb") as out_fh:
            while True:
                chunk = await upload.read(_CHUNK_SIZE)
                if not chunk:
                    break
                if len(first_chunk_head) < 4:
                    need = 4 - len(first_chunk_head)
                    first_chunk_head += chunk[:need]
                total_written += len(chunk)
                if total_written > max_bytes:
                    raise HTTPException(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        detail=f"Upload exceeds maximum allowed size of {max_upload_mb} MB.",
                    )
                out_fh.write(chunk)
    except HTTPException:
        dest_path.unlink(missing_ok=True)
        raise
    except Exception as exc:
        dest_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to read uploaded file: {exc}",
        ) from exc
    finally:
        await upload.close()

    if len(first_chunk_head) < 4 or first_chunk_head not in _VALID_MAGIC_4B:
        dest_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid PCAP/PCAPNG magic bytes.",
        )

    return dest_path, safe_display_name or dest_path.name


def _validate_speed(raw_speed: str) -> ReplaySpeedStr:
    if raw_speed not in ("1x", "10x", "max"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="speed must be one of: 1x, 10x, max",
        )
    return raw_speed  # type: ignore[return-value]


def _validate_upload_origin(raw_origin: str | None) -> DataOrigin:
    if raw_origin is None or not raw_origin.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="data_origin is required for uploads (must be REAL_CAPTURE or SYNTHETIC).",
        )
    normalized = raw_origin.strip()
    if normalized not in ("REAL_CAPTURE", "SYNTHETIC"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="data_origin for uploads must be REAL_CAPTURE or SYNTHETIC.",
        )
    return normalized  # type: ignore[return-value]


def _validate_origin(raw_origin: str | None, default: DataOrigin) -> DataOrigin:
    if raw_origin is None or raw_origin == "":
        return default
    if raw_origin not in ("REAL_CAPTURE", "SYNTHETIC", "LIVE"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="data_origin must be REAL_CAPTURE, SYNTHETIC, or LIVE",
        )
    return raw_origin  # type: ignore[return-value]


@router.get("/samples", response_model=list[SampleInfo])
def list_samples(
    manager: Annotated[SessionManager, Depends(get_session_manager)],
) -> list[SampleInfo]:
    """List available capture files in data/samples."""
    return manager.list_samples()


@router.post("/sessions", response_model=SessionRecord, status_code=status.HTTP_201_CREATED)
async def create_session(
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
    manager: Annotated[SessionManager, Depends(get_session_manager)],
) -> SessionRecord:
    """Start a passive replay session from an uploaded PCAP/PCAPNG or a sample file."""
    content_type = (request.headers.get("content-type") or "").lower()

    if "application/json" in content_type:
        body_raw = await request.json()
        req = SessionCreateRequest.model_validate(body_raw)
        try:
            sample_path, inferred_origin = manager.resolve_sample_path(req.sample_name)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        origin = req.data_origin or inferred_origin
        return await manager.start_session(
            file_path=sample_path,
            filename=sample_path.name,
            source_type="sample",
            speed=req.speed,
            data_origin=origin,
        )

    form = await request.form()
    upload_item = form.get("file")
    sample_name = form.get("sample_name")
    speed = _validate_speed(str(form.get("speed") or "max"))
    raw_origin = form.get("data_origin")
    origin_str = str(raw_origin) if raw_origin is not None else None

    if isinstance(upload_item, UploadFile) or hasattr(upload_item, "read"):
        origin = _validate_upload_origin(origin_str)
        saved_path, display_name = await _save_validated_upload(
            upload_item,  # type: ignore[arg-type]
            upload_dir=settings.upload_dir,
            max_upload_mb=settings.max_upload_mb,
        )
        return await manager.start_session(
            file_path=saved_path,
            filename=display_name,
            source_type="upload",
            speed=speed,
            data_origin=origin,
        )

    if isinstance(sample_name, str) and sample_name.strip():
        try:
            sample_path, inferred_origin = manager.resolve_sample_path(sample_name.strip())
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        origin = _validate_origin(origin_str, inferred_origin)
        return await manager.start_session(
            file_path=sample_path,
            filename=sample_path.name,
            source_type="sample",
            speed=speed,
            data_origin=origin,
        )

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Provide either a multipart 'file' upload or a 'sample_name'.",
    )


@router.get("/sessions", response_model=list[SessionRecord])
def list_sessions(
    manager: Annotated[SessionManager, Depends(get_session_manager)],
    limit: int = 50,
    offset: int = 0,
) -> list[SessionRecord]:
    """List recent capture/replay sessions."""
    return manager.list_sessions(limit=max(1, min(limit, 200)), offset=max(0, offset))


@router.get("/sessions/{session_id}", response_model=SessionRecord)
def get_session(
    session_id: str,
    manager: Annotated[SessionManager, Depends(get_session_manager)],
) -> SessionRecord:
    """Retrieve live or persisted session status and counters."""
    try:
        return manager.get_session(session_id)
    except SessionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found") from exc


@router.post("/sessions/{session_id}/pause", response_model=SessionRecord)
async def pause_session(
    session_id: str,
    manager: Annotated[SessionManager, Depends(get_session_manager)],
) -> SessionRecord:
    """Pause an active replay session."""
    try:
        return await manager.pause_session(session_id)
    except SessionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found") from exc
    except InvalidSessionStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/sessions/{session_id}/resume", response_model=SessionRecord)
async def resume_session(
    session_id: str,
    manager: Annotated[SessionManager, Depends(get_session_manager)],
) -> SessionRecord:
    """Resume a paused replay session."""
    try:
        return await manager.resume_session(session_id)
    except SessionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found") from exc
    except InvalidSessionStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/sessions/{session_id}/stop", response_model=SessionRecord)
async def stop_session(
    session_id: str,
    manager: Annotated[SessionManager, Depends(get_session_manager)],
) -> SessionRecord:
    """Stop an active or paused replay session."""
    try:
        return await manager.stop_session(session_id)
    except SessionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found") from exc


@router.post(
    "/sessions/{session_id}/replay",
    response_model=SessionRecord,
    status_code=status.HTTP_201_CREATED,
)
async def replay_existing_session(
    session_id: str,
    manager: Annotated[SessionManager, Depends(get_session_manager)],
    speed: ReplaySpeedStr = "max",
) -> SessionRecord:
    """Start a new replay session using an existing session's capture file at a new speed."""
    try:
        existing = manager.get_session(session_id)
    except SessionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found") from exc
    path = Path(existing.source_path)
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Original capture file is no longer available")
    return await manager.start_session(
        file_path=path,
        filename=existing.filename,
        source_type=existing.source_type,
        speed=speed,
        data_origin=existing.data_origin,
    )
