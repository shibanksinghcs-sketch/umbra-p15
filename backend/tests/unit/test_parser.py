"""Unit tests for dpkt-based PacketParser across protocols, link types, and malformed inputs."""

from __future__ import annotations

import ipaddress
import struct

import dpkt

from app.parsing.parser import (
    DLT_EN10MB,
    DLT_LINUX_SLL,
    DLT_LINUX_SLL2,
    DLT_LOOP,
    DLT_NULL,
    DLT_RAW,
    PacketParser,
)
from app.schemas.packet import TH_ACK, TH_SYN


def _eth_header(ethertype: int) -> bytes:
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb" + struct.pack("!H", ethertype)


def _ipv4_packet(src: str, dst: str, proto: int, payload: bytes, *, off: int = 0) -> bytes:
    total_len = 20 + len(payload)
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        42,
        off,
        64,
        proto,
        0,
        ipaddress.IPv4Address(src).packed,
        ipaddress.IPv4Address(dst).packed,
    )
    return hdr + payload


def _tcp_segment(sport: int, dport: int, flags: int, payload: bytes = b"") -> bytes:
    return (
        struct.pack("!HHIIBBHHH", sport, dport, 100, 200, 5 << 4, flags, 65535, 0, 0) + payload
    )


def _udp_datagram(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def _build_tls_client_hello(sni: str) -> bytes:
    sni_bytes = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(sni_bytes)) + sni_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    ext_sv = struct.pack("!HHB", 0x002B, 3, 2) + struct.pack("!H", 0x0304)
    exts = ext_sni + ext_sv

    body = (
        struct.pack("!H", 0x0303)
        + (b"\x11" * 32)
        + b"\x00"  # session id len 0
        + struct.pack("!HHH", 4, 0x1301, 0x1302)  # 2 cipher suites
        + b"\x01\x00"  # compression null
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = struct.pack("!B", 0x01) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs


def _build_tls_server_hello() -> bytes:
    body = (
        struct.pack("!H", 0x0303)
        + (b"\x22" * 32)
        + b"\x00"  # session id len 0
        + struct.pack("!HB", 0x1301, 0)
        + struct.pack("!HHH", 4, 0x002B, 0)  # empty extension
    )
    hs = struct.pack("!B", 0x02) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0303, len(hs)) + hs


def test_parse_tcp_and_udp_ipv4() -> None:
    parser = PacketParser()
    tcp_frame = _eth_header(0x0800) + _ipv4_packet(
        "10.0.0.1", "10.0.0.2", 6, _tcp_segment(12345, 443, TH_SYN | TH_ACK)
    )
    pkt = parser.parse(1000.5, tcp_frame, DLT_EN10MB)
    assert pkt is not None
    assert pkt.proto == "TCP"
    assert pkt.src_ip == "10.0.0.1"
    assert pkt.dst_ip == "10.0.0.2"
    assert pkt.src_port == 12345
    assert pkt.dst_port == 443
    assert pkt.tcp_flags == (TH_SYN | TH_ACK)
    assert pkt.ip_version == 4

    udp_frame = _eth_header(0x0800) + _ipv4_packet(
        "10.0.0.1", "10.0.0.3", 17, _udp_datagram(5000, 9000, b"hello")
    )
    upkt = parser.parse(1001.0, udp_frame, DLT_EN10MB)
    assert upkt is not None
    assert upkt.proto == "UDP"
    assert upkt.src_port == 5000
    assert upkt.dst_port == 9000
    assert parser.stats.parsed == 2


def test_parse_dns_query_and_response() -> None:
    parser = PacketParser()
    q_dns = dpkt.dns.DNS(
        id=1,
        qr=dpkt.dns.DNS_Q,
        qd=[dpkt.dns.DNS.Q(name="beacon.example.com", type=dpkt.dns.DNS_TXT)],
    )
    frame = _eth_header(0x0800) + _ipv4_packet(
        "192.0.2.5", "198.51.100.53", 17, _udp_datagram(54321, 53, bytes(q_dns))
    )
    pkt = parser.parse(10.0, frame, DLT_EN10MB)
    assert pkt is not None
    assert pkt.dns is not None
    assert pkt.dns.qname == "beacon.example.com"
    assert pkt.dns.qtype == dpkt.dns.DNS_TXT
    assert pkt.dns.is_response is False

    r_dns = dpkt.dns.DNS(
        id=1,
        qr=dpkt.dns.DNS_R,
        rcode=dpkt.dns.DNS_RCODE_NXDOMAIN,
        qd=[dpkt.dns.DNS.Q(name="nx.example.com", type=dpkt.dns.DNS_A)],
    )
    r_frame = _eth_header(0x0800) + _ipv4_packet(
        "198.51.100.53", "192.0.2.5", 17, _udp_datagram(53, 54321, bytes(r_dns))
    )
    rpkt = parser.parse(10.1, r_frame, DLT_EN10MB)
    assert rpkt is not None and rpkt.dns is not None
    assert rpkt.dns.is_response is True
    assert rpkt.dns.rcode == dpkt.dns.DNS_RCODE_NXDOMAIN


def test_parse_tls_client_and_server_hello_and_quic() -> None:
    parser = PacketParser()
    ch = _build_tls_client_hello("api.example.org")
    frame = _eth_header(0x0800) + _ipv4_packet(
        "10.1.1.2", "93.184.216.34", 6, _tcp_segment(55555, 443, TH_ACK, ch)
    )
    pkt = parser.parse(1.0, frame, DLT_EN10MB)
    assert pkt is not None and pkt.tls is not None
    assert pkt.tls.is_client_hello is True
    assert pkt.tls.is_server_hello is False
    assert pkt.tls.sni == "api.example.org"
    assert pkt.tls.cipher_suites == (0x1301, 0x1302)
    assert 0x0000 in pkt.tls.extensions
    assert pkt.tls.ja3 is not None and len(pkt.tls.ja3) == 32
    assert pkt.tls.ja4 is not None and pkt.tls.ja4.startswith("t13d020200_")

    sh = _build_tls_server_hello()
    sh_frame = _eth_header(0x0800) + _ipv4_packet(
        "93.184.216.34", "10.1.1.2", 6, _tcp_segment(443, 55555, TH_ACK, sh)
    )
    spkt = parser.parse(1.1, sh_frame, DLT_EN10MB)
    assert spkt is not None and spkt.tls is not None
    assert spkt.tls.is_server_hello is True
    assert spkt.tls.cipher_suites == (0x1301,)
    assert spkt.tls.ja3s is not None and len(spkt.tls.ja3s) == 32

    quic_payload = b"\xc0" + struct.pack("!I", 0x00000001) + (b"\x00" * 16)
    q_frame = _eth_header(0x0800) + _ipv4_packet(
        "10.1.1.2", "93.184.216.34", 17, _udp_datagram(55556, 443, quic_payload)
    )
    qpkt = parser.parse(1.2, q_frame, DLT_EN10MB)
    assert qpkt is not None and qpkt.quic is not None
    assert qpkt.quic.present is True
    assert qpkt.quic.version == 1


def test_link_types_vlan_sll_raw_loopback_and_ipv6() -> None:
    parser = PacketParser()
    ip4_tcp = _ipv4_packet("10.0.0.1", "10.0.0.2", 6, _tcp_segment(1000, 80, TH_SYN))

    # 802.1Q VLAN
    vlan_frame = _eth_header(0x8100) + struct.pack("!HH", 100, 0x0800) + ip4_tcp
    assert parser.parse(1.0, vlan_frame, DLT_EN10MB) is not None

    # Linux cooked SLL (v1)
    sll_frame = struct.pack("!HHH8sH", 0, 1, 6, b"\x00" * 8, 0x0800) + ip4_tcp
    assert parser.parse(1.1, sll_frame, DLT_LINUX_SLL) is not None

    # Linux cooked SLL2 (20-byte header)
    sll2_frame = struct.pack("!HHIHBB8s", 0x0800, 0, 1, 1, 0, 0, b"\x00" * 8) + ip4_tcp
    assert parser.parse(1.2, sll2_frame, DLT_LINUX_SLL2) is not None

    # Raw IP
    assert parser.parse(1.3, ip4_tcp, DLT_RAW) is not None

    # Loopback DLT_NULL (little-endian AF_INET=2) & DLT_LOOP (big-endian AF_INET=2)
    assert parser.parse(1.4, struct.pack("<I", 2) + ip4_tcp, DLT_NULL) is not None
    assert parser.parse(1.5, struct.pack("!I", 2) + ip4_tcp, DLT_LOOP) is not None

    # IPv6 TCP over Ethernet
    tcp_seg = _tcp_segment(4000, 443, TH_SYN)
    ip6_hdr = struct.pack(
        "!IHBB16s16s",
        6 << 28,
        len(tcp_seg),
        6,
        64,
        ipaddress.IPv6Address("2001:db8::1").packed,
        ipaddress.IPv6Address("2001:db8::2").packed,
    )
    ip6_pkt = parser.parse(1.6, _eth_header(0x86DD) + ip6_hdr + tcp_seg, DLT_EN10MB)
    assert ip6_pkt is not None
    assert ip6_pkt.ip_version == 6
    assert ip6_pkt.src_ip == "2001:db8::1"
    assert ip6_pkt.dst_ip == "2001:db8::2"
    assert parser.stats.parsed == 7


def test_fragments_truncated_garbage_and_unsupported_linktype() -> None:
    parser = PacketParser()

    # IPv4 fragment (MF bit set)
    frag4 = _eth_header(0x0800) + _ipv4_packet(
        "10.0.0.1", "10.0.0.2", 17, _udp_datagram(1000, 2000), off=0x2000
    )
    assert parser.parse(1.0, frag4, DLT_EN10MB) is None

    # IPv6 fragment header (next_hdr = 44)
    frag6_ext = struct.pack("!BBHI", 17, 0, 1, 999)  # next=UDP, frag_off=0, M=1
    udp_seg = _udp_datagram(1000, 2000)
    ip6_frag_hdr = struct.pack(
        "!IHBB16s16s",
        6 << 28,
        len(frag6_ext) + len(udp_seg),
        44,
        64,
        ipaddress.IPv6Address("2001:db8::1").packed,
        ipaddress.IPv6Address("2001:db8::2").packed,
    )
    frag6_pkt = _eth_header(0x86DD) + ip6_frag_hdr + frag6_ext + udp_seg
    assert parser.parse(1.1, frag6_pkt, DLT_EN10MB) is None

    # Non-IP (ARP) -> skipped, not malformed
    arp_frame = _eth_header(0x0806) + (b"\x00" * 28)
    assert parser.parse(1.2, arp_frame, DLT_EN10MB) is None

    # Truncated and garbage frames -> malformed, never raise
    assert parser.parse(1.3, b"", DLT_EN10MB) is None
    assert parser.parse(1.4, b"\x00\x01\x02", DLT_EN10MB) is None
    assert parser.parse(1.5, _eth_header(0x0800) + b"\x45\x00\x00", DLT_EN10MB) is None
    trunc_tcp = _eth_header(0x0800) + _ipv4_packet("1.1.1.1", "2.2.2.2", 6, b"\x00\x50")
    assert parser.parse(1.6, trunc_tcp, DLT_EN10MB) is None

    # Unsupported linktype
    assert parser.parse(1.7, b"\x00" * 20, 999) is None

    assert parser.stats.fragmented == 2
    assert parser.stats.skipped == 3  # 2 fragmented + 1 ARP
    assert parser.stats.malformed == 4
    assert parser.stats.unsupported_linktype == 1


def test_ja3_reference_vector_and_grease_filtering() -> None:
    """Verify exact JA3 MD5 against Salesforce reference vector & GREASE removal."""
    parser = PacketParser()
    # Reference ClientHello: TLS 1.0 (769), ciphers 47-53-5-10-49161-49162-49171-49172-50-56-19-4,
    # extensions 0-10-11 (plus GREASE 0x0A0A injected into ciphers, extensions, and curves)
    sni_b = b"example.com"
    sni_entry = struct.pack("!BH", 0, len(sni_b)) + sni_b
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    ext_grease = struct.pack("!HH", 0x2A2A, 0)
    ext_curves = struct.pack("!HHHHHHH", 0x000A, 10, 8, 0x1A1A, 23, 24, 25)
    ext_ec_fmt = struct.pack("!HHBB", 0x000B, 2, 1, 0)
    exts = ext_grease + ext_sni + ext_curves + ext_ec_fmt

    ciphers = (0x0A0A, 47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4)
    ciphers_bytes = struct.pack(f"!H{len(ciphers)}H", len(ciphers) * 2, *ciphers)
    body = (
        struct.pack("!H", 0x0301)
        + (b"\x00" * 32)
        + b"\x00"
        + ciphers_bytes
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = struct.pack("!B", 0x01) + len(body).to_bytes(3, "big") + body
    tls_rec = struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs

    frame = _eth_header(0x0800) + _ipv4_packet(
        "10.0.0.10", "93.184.216.34", 6, _tcp_segment(50000, 443, TH_SYN, tls_rec)
    )
    pkt = parser.parse(1.0, frame, DLT_EN10MB)
    assert pkt is not None and pkt.tls is not None
    assert pkt.tls.ja3 == "ada70206e40642a3e4461f35503241d5"
    assert pkt.tls.ja4 is not None
    assert pkt.tls.ja4.startswith("t10d120300_")
