"""Passive packet parser built on dpkt with strict bounds checks and no network I/O."""

from __future__ import annotations

import hashlib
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

# RFC 8701 TLS GREASE values excluded from JA3 / JA3S / JA4 fingerprints
GREASE_VALUES = frozenset(
    {
        0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A,
        0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
        0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
        0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
    }
)

_TLS_VERSION_JA4 = {
    0x0304: "13",
    0x0303: "12",
    0x0302: "11",
    0x0301: "10",
    0x0300: "s3",
    0x0200: "s2",
    0xFEFF: "d1",
    0xFEFD: "d2",
    0xFEFC: "d3",
}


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
    elliptic_curves: list[int] = []
    ec_point_formats: list[int] = []
    supported_versions: list[int] = []
    alpn_protocols: list[str] = []
    signature_algorithms: list[int] = []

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
                elif ext_type == 0x000A and hs_type == 0x01:
                    elliptic_curves = _extract_uint16_list(ext_data)
                elif ext_type == 0x000B and hs_type == 0x01:
                    ec_point_formats = _extract_uint8_list(ext_data)
                elif ext_type == 0x002B:
                    if hs_type == 0x01:
                        supported_versions = _extract_uint8_prefixed_uint16_list(ext_data)
                    elif len(ext_data) >= 2:
                        supported_versions = [int.from_bytes(ext_data[0:2], "big")]
                elif ext_type == 0x0010 and hs_type == 0x01:
                    alpn_protocols = _extract_alpn(ext_data)
                elif ext_type == 0x000D and hs_type == 0x01:
                    signature_algorithms = _extract_uint16_list(ext_data)

                pos += ext_len

    is_ch = hs_type == 0x01
    is_sh = hs_type == 0x02
    ja3: str | None = None
    ja3s: str | None = None
    ja4: str | None = None

    if is_ch:
        ja3 = compute_ja3(
            version=hello_ver,
            cipher_suites=cipher_suites,
            extensions=extensions,
            elliptic_curves=elliptic_curves,
            ec_point_formats=ec_point_formats,
        )
        ja4 = compute_ja4(
            proto="t",
            hello_version=hello_ver,
            supported_versions=supported_versions,
            sni=sni,
            cipher_suites=cipher_suites,
            extensions=extensions,
            alpn_protocols=alpn_protocols,
            signature_algorithms=signature_algorithms,
        )
    elif is_sh:
        ja3s = compute_ja3s(
            version=hello_ver,
            cipher_suite=cipher_suites[0],
            extensions=extensions,
        )

    return TlsMetadata(
        version=hello_ver,
        sni=sni,
        cipher_suites=tuple(cipher_suites),
        extensions=tuple(extensions),
        ja3=ja3,
        ja3s=ja3s,
        ja4=ja4,
        is_client_hello=is_ch,
        is_server_hello=is_sh,
    )


def _extract_uint16_list(ext_data: bytes) -> list[int]:
    if len(ext_data) < 2:
        return []
    list_len = int.from_bytes(ext_data[0:2], "big")
    if list_len % 2 != 0 or 2 + list_len > len(ext_data):
        return []
    return [
        int.from_bytes(ext_data[2 + i : 4 + i], "big") for i in range(0, list_len, 2)
    ]


def _extract_uint8_list(ext_data: bytes) -> list[int]:
    if len(ext_data) < 1:
        return []
    list_len = ext_data[0]
    if 1 + list_len > len(ext_data):
        return []
    return list(ext_data[1 : 1 + list_len])


def _extract_uint8_prefixed_uint16_list(ext_data: bytes) -> list[int]:
    if len(ext_data) < 1:
        return []
    list_len = ext_data[0]
    if list_len % 2 != 0 or 1 + list_len > len(ext_data):
        return []
    return [
        int.from_bytes(ext_data[1 + i : 3 + i], "big") for i in range(0, list_len, 2)
    ]


def _extract_alpn(ext_data: bytes) -> list[str]:
    if len(ext_data) < 2:
        return []
    total_len = int.from_bytes(ext_data[0:2], "big")
    if 2 + total_len > len(ext_data):
        return []
    protos: list[str] = []
    idx = 2
    end = 2 + total_len
    while idx < end:
        plen = ext_data[idx]
        idx += 1
        if idx + plen > end:
            break
        if plen > 0:
            protos.append(ext_data[idx : idx + plen].decode("ascii", errors="replace"))
        idx += plen
    return protos


def compute_ja3(
    *,
    version: int,
    cipher_suites: list[int],
    extensions: list[int],
    elliptic_curves: list[int],
    ec_point_formats: list[int],
) -> str:
    """Compute JA3 MD5 digest from TLS ClientHello fields (GREASE filtered)."""
    ciphers_str = "-".join(str(c) for c in cipher_suites if c not in GREASE_VALUES)
    exts_str = "-".join(str(e) for e in extensions if e not in GREASE_VALUES)
    curves_str = "-".join(str(g) for g in elliptic_curves if g not in GREASE_VALUES)
    fmts_str = "-".join(str(f) for f in ec_point_formats)
    ja3_raw = f"{version},{ciphers_str},{exts_str},{curves_str},{fmts_str}"
    return hashlib.md5(ja3_raw.encode("ascii")).hexdigest()


def compute_ja3s(
    *,
    version: int,
    cipher_suite: int,
    extensions: list[int],
) -> str:
    """Compute JA3S MD5 digest from TLS ServerHello fields (GREASE filtered)."""
    exts_str = "-".join(str(e) for e in extensions if e not in GREASE_VALUES)
    ja3s_raw = f"{version},{cipher_suite},{exts_str}"
    return hashlib.md5(ja3s_raw.encode("ascii")).hexdigest()


def compute_ja4(
    *,
    proto: str,
    hello_version: int,
    supported_versions: list[int],
    sni: str | None,
    cipher_suites: list[int],
    extensions: list[int],
    alpn_protocols: list[str],
    signature_algorithms: list[int],
) -> str:
    """Compute JA4 fingerprint ({a}_{b}_{c}) from ClientHello metadata (GREASE filtered)."""
    non_grease_sv = [v for v in supported_versions if v not in GREASE_VALUES]
    eff_ver = max(non_grease_sv) if non_grease_sv else hello_version
    ver_code = _TLS_VERSION_JA4.get(eff_ver, "00")

    sni_code = "d" if sni else "i"
    clean_ciphers = [c for c in cipher_suites if c not in GREASE_VALUES]
    clean_exts = [e for e in extensions if e not in GREASE_VALUES]

    cipher_cnt = f"{min(len(clean_ciphers), 99):02d}"
    ext_cnt = f"{min(len(clean_exts), 99):02d}"

    if alpn_protocols and alpn_protocols[0]:
        first_alpn = alpn_protocols[0]
        alpn_code = f"{first_alpn[0]}{first_alpn[-1]}"
    else:
        alpn_code = "00"

    part_a = f"{proto}{ver_code}{sni_code}{cipher_cnt}{ext_cnt}{alpn_code}"

    if clean_ciphers:
        sorted_ciphers = ",".join(f"{c:04x}" for c in sorted(clean_ciphers))
        part_b = hashlib.sha256(sorted_ciphers.encode("ascii")).hexdigest()[:12]
    else:
        part_b = "000000000000"

    # Per JA4 spec, part_c excludes SNI (0x0000) and ALPN (0x0010) from sorted extensions
    filtered_exts = sorted(e for e in clean_exts if e not in (0x0000, 0x0010))
    if not filtered_exts and not signature_algorithms:
        part_c = "000000000000"
    else:
        ext_hex = ",".join(f"{e:04x}" for e in filtered_exts)
        if signature_algorithms:
            sig_hex = ",".join(f"{s:04x}" for s in signature_algorithms)
            raw_c = f"{ext_hex}_{sig_hex}"
        else:
            raw_c = ext_hex
        part_c = hashlib.sha256(raw_c.encode("ascii")).hexdigest()[:12]

    return f"{part_a}_{part_b}_{part_c}"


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
