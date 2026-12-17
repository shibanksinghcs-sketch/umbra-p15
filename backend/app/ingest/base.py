"""PacketSource protocol and shared ingest errors."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Protocol, runtime_checkable

from app.schemas.packet import ParsedPacket


class InvalidCaptureError(ValueError):
    """Raised when a capture file header is invalid or unsupported."""


@runtime_checkable
class PacketSource(Protocol):
    """Async streaming source of ParsedPacket records (passive, read-only)."""

    def packets(self) -> AsyncIterator[ParsedPacket]:
        """Yield ParsedPacket objects lazily one at a time."""
        ...
