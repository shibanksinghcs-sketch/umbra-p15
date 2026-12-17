"""Passive packet parser built on dpkt with strict bounds checks and no network I/O."""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

import dpkt

from app.schemas.packet import DnsMetadata, ParsedPacket, QuicMetadata, TlsMetadata

# Data Link Types (libpcap / pcapng)
DLT_NULL = 0
DLT_EN10MB = 1
DLT_RAW_ALT_12 = 12
DLT_RAW_ALT_14 = 14
DLT_RAW = 101
DLT_LOOP = 108
DLT_LINUX_SLL = 113
DLT_LINUX_SLL2 = 276

_ETH_TYPE_IP = 0x0800
_ETH_TYPE_IP6 = 0x86DD
_ETH_TYPE_8021Q = 0x8100
_ETH_TYPE_8021AD = 0x88A8

_IP_PROTO_ICMP = 1
_IP_PROTO_TCP = 6
_IP_PROTO_UDP = 17
_IP_PROTO_FRAGMENT = 44
_IP_PROTO_ICMPV6 = 58

_DNS_PORTS = frozenset({53, 5353})
_QUIC_PORTS = frozenset({443, 8443})


@dataclass(slots=True)
class ParserStats:
    """Counters maintained by PacketParser."""

    parsed: int = 0
    skipped: int = 0
    malformed: int = 0
    unsupported_linktype: int = 0
    fragmented: int = 0


def _bytes_to_ip_str(raw_addr: bytes) -> str:
    """Format raw IPv4 (4B) or IPv6 (16B) bytes without importing socket."""
    return str(ipaddress.ip_address(raw_addr))


def _parse_tls_metadata(payload: bytes) -> TlsMetadata | None:
    """Best-effort bounds-checked parser for TLS ClientHello and ServerHello records."""
    if len(payload) < 9:
        return None

    content_type = payload[0]
    record_ver = int.from_bytes(payload[1:3], "big")
    record_len = int.from_bytes(payload[3:5], "big")
    if content_type != 0x16 or record_ver < 0x0300 or record_ver > 0x0304:
        return None
    if record_len < 4 or 5 + record_len > len(payload):
        return None

    hs = payload[5 : 5 + record_len]
    hs_type = hs[0]
    hs_len = int.from_bytes(hs[1:4], "big")
    if hs_type not in (0x01, 0x02):
        return None
    if 4 + hs_len > len(hs):
        return None

    body = hs[4 : 4 + hs_len]
    if len(body) < 34:
        return None

    hello_ver = int.from_bytes(body[0:2], "big")
    pos = 34  # 2 bytes version + 32 bytes random

    if pos >= len(body):
        return None
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos > len(body):
        return None

    cipher_suites: list[int] = []
    if hs_type == 0x01:
        if pos + 2 > len(body):
            return None
        cs_len = int.from_bytes(body[pos : pos + 2], "big")
        pos += 2
        if cs_len % 2 != 0 or pos + cs_len > len(body):
            return None
        for i in range(0, cs_len, 2):
            cipher_suites.append(int.from_bytes(body[pos + i : pos + i + 2], "big"))
        pos += cs_len

        if pos >= len(body):
            return None
        comp_len = body[pos]
        pos += 1 + comp_len
        if pos > len(body):
            return None
    else:
        # ServerHello: single 2-byte cipher suite + 1-byte compression method
        if pos + 3 > len(body):
            return None
        cipher_suites.append(int.from_bytes(body[pos : pos + 2], "big"))
        pos += 3

    extensions: list[int] = []
    sni: str | None = None
    if pos + 2 <= len(body):
        ext_total_len = int.from_bytes(body[pos : pos + 2], "big")
        pos += 2
        ext_end = pos + ext_total_len
        if ext_end <= len(body):
            while pos + 4 <= ext_end:
                ext_type = int.from_bytes(body[pos : pos + 2], "big")
                ext_len = int.from_bytes(body[pos + 2 : pos + 4], "big")
                pos += 4
                if pos + ext_len > ext_end:
                    break
                ext_data = body[pos : pos + ext_len]
                extensions.append(ext_type)

                if ext_type == 0x0000 and hs_type == 0x01 and len(ext_data) >= 5:
                    sni = _extract_sni(ext_data)

                pos += ext_len

    return TlsMetadata(
        version=hello_ver,
        sni=sni,
        cipher_suites=tuple(cipher_suites),
        extensions=tuple(extensions),
        ja3=None,
        ja3s=None,
        ja4=None,
        is_client_hello=(hs_type == 0x01),
        is_server_hello=(hs_type == 0x02),
    )


def _extract_sni(ext_data: bytes) -> str | None:
    """Extract hostname from TLS server_name extension payload."""
    if len(ext_data) < 5:
        return None
    list_len = int.from_bytes(ext_data[0:2], "big")
    if 2 + list_len > len(ext_data):
        return None
    idx = 2
    end = 2 + list_len
    while idx + 3 <= end:
        name_type = ext_data[idx]
        name_len = int.from_bytes(ext_data[idx + 1 : idx + 3], "big")
        idx += 3
        if idx + name_len > end:
            break
        if name_type == 0 and name_len > 0:
            return ext_data[idx : idx + name_len].decode("ascii", errors="replace")
        idx += name_len
    return None


def _parse_dns_metadata(payload: bytes) -> DnsMetadata | None:
    """Parse DNS header and first question record using dpkt."""
    if len(payload) < 12:
        return None
    try:
        dns = dpkt.dns.DNS(payload)
    except (dpkt.UnpackError, struct.error, ValueError, IndexError):
        return None

    qname: str | None = None
    qtype: int | None = None
    if dns.qd:
        first_q = dns.qd[0]
        raw_name = getattr(first_q, "name", None)
        if isinstance(raw_name, bytes):
            qname = raw_name.decode("utf-8", errors="replace")
        elif isinstance(raw_name, str):
            qname = raw_name
        raw_type = getattr(first_q, "type", None)
        if isinstance(raw_type, int):
            qtype = raw_type

    return DnsMetadata(
        qname=qname,
        qtype=qtype,
        is_response=(dns.qr == dpkt.dns.DNS_R),
        rcode=int(dns.rcode),
        answer_count=len(dns.an),
    )


def _parse_quic_metadata(payload: bytes, sport: int, dport: int) -> QuicMetadata | None:
    """Best-effort detection of QUIC long-header packets on common QUIC ports."""
    if sport not in _QUIC_PORTS and dport not in _QUIC_PORTS:
        return None
    if len(payload) < 5:
        return None
    first_byte = payload[0]
    # QUIC long header: Header Form (0x80) = 1, Fixed Bit (0x40) = 1
    if (first_byte & 0xC0) != 0xC0:
        return None
    version = int.from_bytes(payload[1:5], "big")
    if version == 0:
        return None
    return QuicMetadata(present=True, version=version)


class PacketParser:
    """Parse raw capture frames into ParsedPacket objects."""

    def __init__(self) -> None:
        self.stats = ParserStats()

    def parse(
        self,
        ts: float,
        raw: bytes,
        linktype: int,
        ingest_ts: float | None = None,
    ) -> ParsedPacket | None:
        """Parse one packet frame. Malformed/truncated/skipped packets never raise."""
        if not raw:
            self.stats.malformed += 1
            return None

        try:
            ethertype, l3_bytes = self._strip_link_layer(raw, linktype)
        except _UnsupportedLinkTypeError:
            self.stats.unsupported_linktype += 1
            return None
        except _MalformedPacketError:
            self.stats.malformed += 1
            return None

        if ethertype is None:
            self.stats.skipped += 1
            return None

        if ethertype == _ETH_TYPE_IP:
            return self._parse_ipv4(ts, len(raw), l3_bytes, ingest_ts)
        if ethertype == _ETH_TYPE_IP6:
            return self._parse_ipv6(ts, len(raw), l3_bytes, ingest_ts)

        # Non-IP link-layer frame (ARP, LLDP, etc.)
        self.stats.skipped += 1
        return None

    def _strip_link_layer(self, raw: bytes, linktype: int) -> tuple[int | None, bytes]:
        """Strip L2 framing and return (ethertype, l3_bytes)."""
        if linktype == DLT_EN10MB:
            if len(raw) < 14:
                raise _MalformedPacketError
            ethertype = int.from_bytes(raw[12:14], "big")
            offset = 14
            # Handle 802.1Q and 802.1ad QinQ VLAN tags cleanly (stacked or single)
            while ethertype in (_ETH_TYPE_8021Q, _ETH_TYPE_8021AD):
                if offset + 4 > len(raw):
                    raise _MalformedPacketError
                ethertype = int.from_bytes(raw[offset + 2 : offset + 4], "big")
                offset += 4
            if ethertype <= 1500:
                return None, b""
            return ethertype, raw[offset:]

        if linktype == DLT_LINUX_SLL:
            if len(raw) < 16:
                raise _MalformedPacketError
            try:
                sll = dpkt.sll.SLL(raw)
            except (dpkt.UnpackError, struct.error, ValueError, IndexError) as exc:
                raise _MalformedPacketError from exc
            ethertype = int(sll.ethtype)
            payload = bytes(sll.data) if isinstance(sll.data, (bytes, bytearray)) else raw[16:]
            if ethertype in (_ETH_TYPE_8021Q, _ETH_TYPE_8021AD):
                return self._strip_vlan(payload)
            return ethertype, payload

        if linktype == DLT_LINUX_SLL2:
            if len(raw) < 20:
                raise _MalformedPacketError
            ethertype = int.from_bytes(raw[0:2], "big")
            payload = raw[20:]
            if ethertype in (_ETH_TYPE_8021Q, _ETH_TYPE_8021AD):
                return self._strip_vlan(payload)
            return ethertype, payload

        if linktype in (DLT_RAW, DLT_RAW_ALT_12, DLT_RAW_ALT_14):
            version = raw[0] >> 4
            if version == 4:
                return _ETH_TYPE_IP, raw
            if version == 6:
                return _ETH_TYPE_IP6, raw
            raise _MalformedPacketError

        if linktype in (DLT_NULL, DLT_LOOP):
            if len(raw) < 4:
                raise _MalformedPacketError
            af = int.from_bytes(raw[0:4], "big" if linktype == DLT_LOOP else "little")
            if linktype == DLT_NULL and af not in (2, 10, 24, 28, 30):
                af_be = int.from_bytes(raw[0:4], "big")
                if af_be in (2, 10, 24, 28, 30):
                    af = af_be
            if af == 2:
                return _ETH_TYPE_IP, raw[4:]
            if af in (10, 24, 28, 30):
                return _ETH_TYPE_IP6, raw[4:]
            return None, b""

        raise _UnsupportedLinkTypeError

    def _strip_vlan(self, payload: bytes) -> tuple[int, bytes]:
        offset = 0
        ethertype = _ETH_TYPE_8021Q
        while ethertype in (_ETH_TYPE_8021Q, _ETH_TYPE_8021AD):
            if offset + 4 > len(payload):
                raise _MalformedPacketError
            ethertype = int.from_bytes(payload[offset + 2 : offset + 4], "big")
            offset += 4
        return ethertype, payload[offset:]

    def _parse_ipv4(
        self,
        ts: float,
        wire_len: int,
        raw_ip: bytes,
        ingest_ts: float | None,
    ) -> ParsedPacket | None:
        if len(raw_ip) < 20:
            self.stats.malformed += 1
            return None
        try:
            ip = dpkt.ip.IP(raw_ip)
        except (dpkt.UnpackError, struct.error, ValueError, IndexError):
            self.stats.malformed += 1
            return None

        if ip.v != 4 or ip.hl < 5 or len(raw_ip) < ip.hl * 4:
            self.stats.malformed += 1
            return None

        # Skip IPv4 fragments cleanly
        if ip.mf != 0 or ip.offset != 0:
            self.stats.fragmented += 1
            self.stats.skipped += 1
            return None

        l4_bytes = raw_ip[ip.hl * 4 :]
        src_ip = _bytes_to_ip_str(ip.src)
        dst_ip = _bytes_to_ip_str(ip.dst)
        return self._parse_l4(
            ts=ts,
            wire_len=wire_len,
            ip_version=4,
            src_ip=src_ip,
            dst_ip=dst_ip,
            ttl=int(ip.ttl),
            proto_num=int(ip.p),
            l4_bytes=l4_bytes,
            ingest_ts=ingest_ts,
        )

    def _parse_ipv6(
        self,
        ts: float,
        wire_len: int,
        raw_ip6: bytes,
        ingest_ts: float | None,
    ) -> ParsedPacket | None:
        if len(raw_ip6) < 40:
            self.stats.malformed += 1
            return None
        try:
            ip6 = dpkt.ip6.IP6(raw_ip6)
        except (dpkt.UnpackError, struct.error, ValueError, IndexError):
            self.stats.malformed += 1
            return None

        if ip6.v != 6:
            self.stats.malformed += 1
            return None

        ext_hdrs = getattr(ip6, "extension_hdrs", {})
        if _IP_PROTO_FRAGMENT in ext_hdrs:
            self.stats.fragmented += 1
            self.stats.skipped += 1
            return None

        proto_num = int(getattr(ip6, "p", ip6.nxt))
        if isinstance(ip6.data, (dpkt.Packet, bytes, bytearray)):
            l4_bytes = bytes(ip6.data)
        else:
            l4_bytes = raw_ip6[40:]

        src_ip = _bytes_to_ip_str(ip6.src)
        dst_ip = _bytes_to_ip_str(ip6.dst)
        return self._parse_l4(
            ts=ts,
            wire_len=wire_len,
            ip_version=6,
            src_ip=src_ip,
            dst_ip=dst_ip,
            ttl=int(ip6.hlim),
            proto_num=proto_num,
            l4_bytes=l4_bytes,
            ingest_ts=ingest_ts,
        )

    def _parse_l4(
        self,
        *,
        ts: float,
        wire_len: int,
        ip_version: int,
        src_ip: str,
        dst_ip: str,
        ttl: int,
        proto_num: int,
        l4_bytes: bytes,
        ingest_ts: float | None,
    ) -> ParsedPacket | None:
        src_port: int | None = None
        dst_port: int | None = None
        tcp_flags: int | None = None
        dns_meta: DnsMetadata | None = None
        tls_meta: TlsMetadata | None = None
        quic_meta: QuicMetadata | None = None

        if proto_num == _IP_PROTO_TCP:
            if len(l4_bytes) < 20:
                self.stats.malformed += 1
                return None
            try:
                tcp = dpkt.tcp.TCP(l4_bytes)
            except (dpkt.UnpackError, struct.error, ValueError, IndexError):
                self.stats.malformed += 1
                return None
            if tcp.off < 5 or len(l4_bytes) < tcp.off * 4:
                self.stats.malformed += 1
                return None
            proto = "TCP"
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            tcp_flags = int(tcp.flags)
            app_payload = l4_bytes[tcp.off * 4 :]
            if app_payload:
                tls_meta = _parse_tls_metadata(app_payload)

        elif proto_num == _IP_PROTO_UDP:
            if len(l4_bytes) < 8:
                self.stats.malformed += 1
                return None
            try:
                udp = dpkt.udp.UDP(l4_bytes)
            except (dpkt.UnpackError, struct.error, ValueError, IndexError):
                self.stats.malformed += 1
                return None
            if udp.ulen < 8:
                self.stats.malformed += 1
                return None
            proto = "UDP"
            src_port = int(udp.sport)
            dst_port = int(udp.dport)
            app_payload = l4_bytes[8:]
            if app_payload:
                if src_port in _DNS_PORTS or dst_port in _DNS_PORTS:
                    dns_meta = _parse_dns_metadata(app_payload)
                quic_meta = _parse_quic_metadata(app_payload, src_port, dst_port)

        elif proto_num == _IP_PROTO_ICMP:
            if len(l4_bytes) < 4:
                self.stats.malformed += 1
                return None
            proto = "ICMP"

        elif proto_num == _IP_PROTO_ICMPV6:
            if len(l4_bytes) < 4:
                self.stats.malformed += 1
                return None
            proto = "ICMPv6"

        else:
            proto = f"IP_{proto_num}"

        self.stats.parsed += 1
        return ParsedPacket(
            ts=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            proto=proto,
            length=wire_len,
            ttl=ttl,
            tcp_flags=tcp_flags,
            dns=dns_meta,
            tls=tls_meta,
            quic=quic_meta,
            ip_version=ip_version,
            ingest_ts=ingest_ts,
        )


class _MalformedPacketError(Exception):
    """Internal signal for malformed/truncated link-layer frames."""


class _UnsupportedLinkTypeError(Exception):
    """Internal signal for unsupported PCAP link-layer types."""
