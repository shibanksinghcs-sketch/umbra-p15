"""Lazy PCAP and PCAPNG replay source with monotonic timing and pause/resume/stop."""

from __future__ import annotations

import asyncio
import struct
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import BinaryIO, Literal

from app.ingest.base import InvalidCaptureError
from app.parsing.parser import PacketParser, ParserStats
from app.schemas.packet import ParsedPacket

ReplaySpeed = Literal["1x", "10x", "max"]

# Libpcap magic numbers
_PCAP_MAGIC_LE_US = 0xA1B2C3D4
_PCAP_MAGIC_BE_US = 0xD4C3B2A1
_PCAP_MAGIC_LE_NS = 0xA1B23C4D
_PCAP_MAGIC_BE_NS = 0x4D3CB2A1

# PCAPNG block types
_PCAPNG_SHB = 0x0A0D0D0A
_PCAPNG_IDB = 0x00000001
_PCAPNG_PB = 0x00000002
_PCAPNG_SPB = 0x00000003
_PCAPNG_EPB = 0x00000006
_PCAPNG_BOM_LE = 0x1A2B3C4D

_MAX_REASONABLE_PACKET_LEN = 262_144


def _parse_speed(speed: ReplaySpeed | float) -> float | None:
    """Return numeric multiplier or None for max (no sleep)."""
    if speed == "max":
        return None
    if speed == "1x":
        return 1.0
    if speed == "10x":
        return 10.0
    if isinstance(speed, (int, float)) and speed > 0:
        return float(speed)
    raise ValueError(f"Unsupported replay speed: {speed!r}")


def _iter_pcap_records(
    fh: BinaryIO, first_four: bytes, stats: ParserStats
) -> Iterator[tuple[float, int, bytes]]:
    """Lazily yield (ts_seconds, linktype, raw_bytes) from a libpcap stream."""
    magic_le = struct.unpack("<I", first_four)[0]
    if magic_le in (_PCAP_MAGIC_LE_US, _PCAP_MAGIC_LE_NS):
        endian = "<"
        ts_divisor = 1_000_000_000.0 if magic_le == _PCAP_MAGIC_LE_NS else 1_000_000.0
    elif magic_le in (_PCAP_MAGIC_BE_US, _PCAP_MAGIC_BE_NS):
        endian = ">"
        ts_divisor = 1_000_000_000.0 if magic_le == _PCAP_MAGIC_BE_NS else 1_000_000.0
    else:
        raise InvalidCaptureError("Unrecognized PCAP magic bytes")

    rest_hdr = fh.read(20)
    if len(rest_hdr) < 20:
        raise InvalidCaptureError("Truncated PCAP global header")

    _ver_maj, _ver_min, _thiszone, _sigfigs, _snaplen, linktype = struct.unpack(
        f"{endian}HHIIII", rest_hdr
    )

    pkt_hdr_struct = struct.Struct(f"{endian}IIII")
    while True:
        pkt_hdr = fh.read(16)
        if not pkt_hdr:
            break
        if len(pkt_hdr) < 16:
            stats.malformed += 1
            break
        ts_sec, ts_subsec, caplen, _origlen = pkt_hdr_struct.unpack(pkt_hdr)
        if caplen > _MAX_REASONABLE_PACKET_LEN:
            stats.malformed += 1
            break
        raw = fh.read(caplen)
        if len(raw) < caplen:
            stats.malformed += 1
            break
        yield (ts_sec + (ts_subsec / ts_divisor), linktype, raw)


def _parse_pcapng_idb_options(opts_bytes: bytes, endian: str) -> tuple[float, int]:
    """Extract (ts_divisor, ts_offset) from IDB option TLVs."""
    ts_divisor = 1_000_000.0
    ts_offset = 0
    pos = 0
    while pos + 4 <= len(opts_bytes):
        opt_code, opt_len = struct.unpack(f"{endian}HH", opts_bytes[pos : pos + 4])
        pos += 4
        if opt_code == 0:
            break
        padded_len = (opt_len + 3) & ~3
        if pos + padded_len > len(opts_bytes):
            break
        val = opts_bytes[pos : pos + opt_len]
        if opt_code == 9 and len(val) == 1:
            raw_res = val[0]
            base = 2 if (raw_res & 0x80) else 10
            exp = raw_res & 0x7F
            ts_divisor = float(base**exp)
        elif opt_code == 14 and len(val) == 8:
            ts_offset = struct.unpack(f"{endian}q", val)[0]
        pos += padded_len
    return ts_divisor, ts_offset


def _iter_pcapng_records(
    fh: BinaryIO, first_four: bytes, stats: ParserStats
) -> Iterator[tuple[float, int, bytes]]:
    """Lazily yield (ts_seconds, linktype, raw_bytes) from a PCAPNG stream."""
    fh.seek(0)
    endian = "<"
    interfaces: list[tuple[int, float, int]] = []

    while True:
        hdr = fh.read(8)
        if not hdr:
            break
        if len(hdr) < 8:
            stats.malformed += 1
            break

        blk_type_le = struct.unpack("<I", hdr[:4])[0]
        if blk_type_le == _PCAPNG_SHB:
            # Peek BOM at offset 8..12 to set section endianness
            rest_shb_start = fh.read(4)
            if len(rest_shb_start) < 4:
                raise InvalidCaptureError("Truncated PCAPNG Section Header Block")
            bom_le = struct.unpack("<I", rest_shb_start)[0]
            endian = "<" if bom_le == _PCAPNG_BOM_LE else ">"
            blk_len = struct.unpack(f"{endian}I", hdr[4:8])[0]
            if blk_len < 28 or blk_len % 4 != 0:
                raise InvalidCaptureError("Invalid PCAPNG SHB block length")
            remaining = blk_len - 12
            body = fh.read(remaining)
            if len(body) < remaining:
                raise InvalidCaptureError("Truncated PCAPNG SHB body")
            interfaces = []
            continue

        blk_type, blk_len = struct.unpack(f"{endian}II", hdr)
        if blk_len < 12 or blk_len > _MAX_REASONABLE_PACKET_LEN + 128 or blk_len % 4 != 0:
            stats.malformed += 1
            break

        remaining = blk_len - 8
        body = fh.read(remaining)
        if len(body) < remaining:
            stats.malformed += 1
            break
        payload = body[:-4]  # strip trailing block length

        if blk_type == _PCAPNG_IDB:
            if len(payload) < 8:
                stats.malformed += 1
                continue
            linktype, _reserved, _snaplen = struct.unpack(f"{endian}HHI", payload[:8])
            ts_divisor, ts_offset = _parse_pcapng_idb_options(payload[8:], endian)
            interfaces.append((linktype, ts_divisor, ts_offset))

        elif blk_type == _PCAPNG_EPB:
            if len(payload) < 20:
                stats.malformed += 1
                continue
            iface_id, ts_high, ts_low, caplen, _origlen = struct.unpack(
                f"{endian}IIIII", payload[:20]
            )
            if iface_id >= len(interfaces) or 20 + caplen > len(payload):
                stats.malformed += 1
                continue
            linktype, ts_divisor, ts_offset = interfaces[iface_id]
            ts = ts_offset + (((ts_high << 32) | ts_low) / ts_divisor)
            yield (ts, linktype, payload[20 : 20 + caplen])

        elif blk_type == _PCAPNG_PB:
            if len(payload) < 20:
                stats.malformed += 1
                continue
            iface_id, _drops, ts_high, ts_low, caplen, _origlen = struct.unpack(
                f"{endian}HHIIII", payload[:20]
            )
            if iface_id >= len(interfaces) or 20 + caplen > len(payload):
                stats.malformed += 1
                continue
            linktype, ts_divisor, ts_offset = interfaces[iface_id]
            ts = ts_offset + (((ts_high << 32) | ts_low) / ts_divisor)
            yield (ts, linktype, payload[20 : 20 + caplen])

        elif blk_type == _PCAPNG_SPB:
            if not interfaces or len(payload) < 4:
                stats.malformed += 1
                continue
            linktype, _ts_divisor, _ts_offset = interfaces[0]
            yield (0.0, linktype, payload[4:])


class PcapReplaySource:
    """Lazy, pausable PCAP/PCAPNG packet replay source."""

    def __init__(
        self,
        path: str | Path,
        *,
        speed: ReplaySpeed | float = "max",
        parser: PacketParser | None = None,
    ) -> None:
        self.path = Path(path)
        self.speed_multiplier = _parse_speed(speed)
        self.parser = parser or PacketParser()

        self._resume_event = asyncio.Event()
        self._resume_event.set()
        self._stopped = False
        self._pause_started: float | None = None
        self._paused_total: float = 0.0

    @property
    def is_paused(self) -> bool:
        return not self._resume_event.is_set()

    @property
    def is_stopped(self) -> bool:
        return self._stopped

    def pause(self) -> None:
        """Pause packet emission."""
        if not self._stopped and self._resume_event.is_set():
            self._pause_started = time.monotonic()
            self._resume_event.clear()

    def resume(self) -> None:
        """Resume packet emission without timing jump."""
        if not self._stopped and not self._resume_event.is_set():
            if self._pause_started is not None:
                self._paused_total += time.monotonic() - self._pause_started
                self._pause_started = None
            self._resume_event.set()

    def stop(self) -> None:
        """Stop replay immediately."""
        self._stopped = True
        self._resume_event.set()

    async def _wait_if_paused(self) -> bool:
        """Block while paused; return False if stopped."""
        while not self._resume_event.is_set():
            if self._stopped:
                return False
            await self._resume_event.wait()
        return not self._stopped

    async def packets(self) -> AsyncIterator[ParsedPacket]:
        """Lazily yield ParsedPacket instances one by one."""
        if not self.path.is_file():
            raise FileNotFoundError(f"Capture file not found: {self.path}")

        with self.path.open("rb") as fh:
            first_four = fh.read(4)
            if len(first_four) < 4:
                raise InvalidCaptureError("Empty or truncated capture file")

            magic_le = struct.unpack("<I", first_four)[0]
            if magic_le == _PCAPNG_SHB:
                record_iter = _iter_pcapng_records(fh, first_four, self.parser.stats)
            elif magic_le in (
                _PCAP_MAGIC_LE_US,
                _PCAP_MAGIC_BE_US,
                _PCAP_MAGIC_LE_NS,
                _PCAP_MAGIC_BE_NS,
            ):
                record_iter = _iter_pcap_records(fh, first_four, self.parser.stats)
            else:
                raise InvalidCaptureError(f"Unsupported capture format magic: 0x{magic_le:08x}")

            first_pkt_ts: float | None = None
            replay_start_mono: float | None = None

            for pkt_ts, linktype, raw_bytes in record_iter:
                if self._stopped:
                    break
                if not await self._wait_if_paused():
                    break

                if self.speed_multiplier is not None:
                    if first_pkt_ts is None or replay_start_mono is None:
                        first_pkt_ts = pkt_ts
                        replay_start_mono = time.monotonic()
                    else:
                        target_elapsed = max(0.0, pkt_ts - first_pkt_ts) / self.speed_multiplier
                        target_mono = replay_start_mono + self._paused_total + target_elapsed
                        while True:
                            if self._stopped:
                                return
                            if not await self._wait_if_paused():
                                return
                            target_mono = replay_start_mono + self._paused_total + target_elapsed
                            remaining = target_mono - time.monotonic()
                            if remaining <= 0.0:
                                break
                            await asyncio.sleep(min(remaining, 0.05))

                ingest_ts = time.monotonic()
                parsed = self.parser.parse(
                    ts=pkt_ts,
                    raw=raw_bytes,
                    linktype=linktype,
                    ingest_ts=ingest_ts,
                )
                if parsed is not None:
                    yield parsed
