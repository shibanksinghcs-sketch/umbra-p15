"""Parsed packet metadata schema for UMBRA's passive streaming pipeline."""

from __future__ import annotations

from dataclasses import dataclass

TH_FIN = 0x01
TH_SYN = 0x02
TH_RST = 0x04
TH_PSH = 0x08
TH_ACK = 0x10
TH_URG = 0x20


@dataclass(slots=True)
class DnsMetadata:
    """Extracted DNS metadata (never performs active DNS resolution)."""

    qname: str | None = None
    qtype: int | None = None
    is_response: bool = False
    rcode: int | None = None
    answer_count: int = 0


@dataclass(slots=True)
class TlsMetadata:
    """Extracted unencrypted TLS handshake metadata (no payload decryption)."""

    version: int | None = None
    sni: str | None = None
    cipher_suites: tuple[int, ...] = ()
    extensions: tuple[int, ...] = ()
    # TODO(M7): compute JA3, JA3S, and JA4 fingerprints from handshake metadata.
    ja3: str | None = None
    ja3s: str | None = None
    ja4: str | None = None
    is_client_hello: bool = False
    is_server_hello: bool = False


@dataclass(slots=True)
class QuicMetadata:
    """Best-effort unencrypted QUIC long-header metadata."""

    present: bool = False
    version: int | None = None


@dataclass(slots=True)
class ParsedPacket:
    """Normalized packet metadata emitted by PacketParser and PacketSource."""

    ts: float
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    proto: str
    length: int
    ttl: int | None
    tcp_flags: int | None = None
    dns: DnsMetadata | None = None
    tls: TlsMetadata | None = None
    quic: QuicMetadata | None = None
    ip_version: int = 4
    ingest_ts: float | None = None
