"""Minimal O(1)-memory streaming PCAP writer (FILE ONLY, never transmits on any interface)."""

from __future__ import annotations

import ipaddress
import struct
from pathlib import Path
from types import TracebackType
from typing import BinaryIO

_PCAP_MAGIC_LE_US = 0xA1B2C3D4
_GLOBAL_HDR_STRUCT = struct.Struct("<IHHiIII")
_PKT_HDR_STRUCT = struct.Struct("<IIII")


class StreamingPcapWriter:
    """Write standard libpcap files packet-by-packet with constant memory."""

    def __init__(self, path: str | Path, *, linktype: int = 1, snaplen: int = 65535) -> None:
        self.path = Path(path)
        self.linktype = linktype
        self.snaplen = snaplen
        self._fh: BinaryIO | None = None
        self.packets_written = 0

    def __enter__(self) -> StreamingPcapWriter:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.path.open("wb")
        self._fh.write(
            _GLOBAL_HDR_STRUCT.pack(
                _PCAP_MAGIC_LE_US,
                2,
                4,
                0,
                0,
                self.snaplen,
                self.linktype,
            )
        )
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    def write_packet(self, ts: float, raw_frame: bytes) -> None:
        """Append one packet record to the PCAP file."""
        if self._fh is None:
            raise RuntimeError("StreamingPcapWriter must be used as a context manager")
        ts_sec = int(ts)
        ts_usec = int(round((ts - ts_sec) * 1_000_000))
        if ts_usec >= 1_000_000:
            ts_sec += 1
            ts_usec -= 1_000_000
        caplen = min(len(raw_frame), self.snaplen)
        self._fh.write(_PKT_HDR_STRUCT.pack(ts_sec, ts_usec, caplen, len(raw_frame)))
        self._fh.write(raw_frame[:caplen])
        self.packets_written += 1


def build_eth_ipv4_tcp_frame(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    *,
    flags: int = 0x02,
    ttl: int = 64,
    payload: bytes = b"",
) -> bytes:
    """Construct a minimal Ethernet + IPv4 + TCP frame for file-only capture tests."""
    src_b = ipaddress.IPv4Address(src_ip).packed
    dst_b = ipaddress.IPv4Address(dst_ip).packed
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        1,
        0,
        5 << 4,
        flags,
        65535,
        0,
        0,
    )
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        ttl,
        6,
        0,
        src_b,
        dst_b,
    )
    eth_hdr = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    return eth_hdr + ip_hdr + tcp_hdr + payload


def build_eth_ipv4_udp_frame(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    *,
    ttl: int = 64,
    payload: bytes = b"",
) -> bytes:
    """Construct a minimal Ethernet + IPv4 + UDP frame for file-only capture tests."""
    src_b = ipaddress.IPv4Address(src_ip).packed
    dst_b = ipaddress.IPv4Address(dst_ip).packed
    udp_hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    total_len = 20 + len(udp_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        ttl,
        17,
        0,
        src_b,
        dst_b,
    )
    eth_hdr = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    return eth_hdr + ip_hdr + udp_hdr + payload
