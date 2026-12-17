"""Generate labelled SYNTHETIC PCAP captures and JSON ground-truth manifests (FILE ONLY)."""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path
from typing import Any

import dpkt

from app.schemas.packet import TH_ACK, TH_PSH, TH_SYN
from scripts.pcap_writer import (
    StreamingPcapWriter,
    build_eth_ipv4_tcp_frame,
    build_eth_ipv4_udp_frame,
)

SCENARIO_NAMES = (
    "syn_flood",
    "spoofed_flood",
    "udp_amplification",
    "port_scan_vertical",
    "port_scan_horizontal",
    "beaconing_jittered",
    "dga_dns",
    "dns_tunnel",
    "exfiltration",
    "encrypted_malware",
    "benign_background",
    "benign_periodic",
)


def _dns_query_bytes(qname: str, qtype: int = dpkt.dns.DNS_A, txid: int = 1) -> bytes:
    pkt = dpkt.dns.DNS(
        id=txid & 0xFFFF,
        qr=dpkt.dns.DNS_Q,
        qd=[dpkt.dns.DNS.Q(name=qname, type=qtype)],
    )
    return bytes(pkt)


def _dns_response_bytes(
    qname: str,
    *,
    qtype: int = dpkt.dns.DNS_A,
    rcode: int = dpkt.dns.DNS_RCODE_NOERR,
    txid: int = 1,
) -> bytes:
    pkt = dpkt.dns.DNS(
        id=txid & 0xFFFF,
        qr=dpkt.dns.DNS_R,
        rcode=rcode,
        qd=[dpkt.dns.DNS.Q(name=qname, type=qtype)],
    )
    return bytes(pkt)


def _build_reference_client_hello(sni: str = "c2.example.invalid") -> bytes:
    """Build TLS 1.0/1.2 ClientHello matching reference JA3 ada70206e40642a3e4461f35503241d5."""
    import struct

    sni_b = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(sni_b)) + sni_b
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    ext_curves = struct.pack("!HHHHHH", 0x000A, 8, 6, 23, 24, 25)
    ext_ec_fmt = struct.pack("!HHBB", 0x000B, 2, 1, 0)
    exts = ext_sni + ext_curves + ext_ec_fmt

    ciphers = (47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4)
    ciphers_bytes = struct.pack(f"!H{len(ciphers)}H", len(ciphers) * 2, *ciphers)
    body = (
        struct.pack("!H", 0x0301)
        + (b"\x33" * 32)
        + b"\x00"
        + ciphers_bytes
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = struct.pack("!B", 0x01) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs


def _write_manifest(
    pcap_path: Path,
    *,
    scenario: str,
    expected_threat_classes: list[str],
    packet_count: int,
    notes: str,
    key_entities: dict[str, str],
) -> Path:
    manifest_path = pcap_path.with_suffix(".manifest.json")
    payload: dict[str, Any] = {
        "scenario": scenario,
        "pcap_file": pcap_path.name,
        "data_origin": "SYNTHETIC",
        "expected_threat_classes": expected_threat_classes,
        "packet_count": packet_count,
        "key_entities": key_entities,
        "notes": notes,
    }
    manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return manifest_path


def generate_scenario(scenario: str, out_dir: Path, *, seed: int = 42) -> tuple[Path, Path]:
    """Generate one labelled synthetic PCAP and its JSON manifest into out_dir."""
    if scenario not in SCENARIO_NAMES:
        raise ValueError(f"Unknown scenario: {scenario!r}")

    out_dir.mkdir(parents=True, exist_ok=True)
    pcap_path = out_dir / f"{scenario}.pcap"
    rng = random.Random(seed)
    base_ts = 1_700_000_000.0

    with StreamingPcapWriter(pcap_path) as writer:
        if scenario == "syn_flood":
            # 160 SYN-only packets in 4 seconds toward 192.168.10.50:80
            for i in range(160):
                frame = build_eth_ipv4_tcp_frame(
                    "198.51.100.25",
                    "192.168.10.50",
                    30000 + i,
                    80,
                    flags=TH_SYN,
                )
                writer.write_packet(base_ts + i * 0.025, frame)
            expected = ["ddos"]
            entities = {"src_ip": "198.51.100.25", "dst_ip": "192.168.10.50"}
            notes = "Unidirectional TCP SYN flood without SYN-ACK/ACK replies."

        elif scenario == "spoofed_flood":
            # 180 SYN-only packets from 45 distinct / spoofed source IPs
            for i in range(180):
                src_ip = f"203.0.{(i % 45) + 1}.{(i * 7) % 250 + 1}"
                frame = build_eth_ipv4_tcp_frame(
                    src_ip,
                    "192.168.10.60",
                    40000 + (i % 1000),
                    443,
                    flags=TH_SYN,
                )
                writer.write_packet(base_ts + i * 0.02, frame)
            expected = ["ddos"]
            entities = {"src_ip": "multiple", "dst_ip": "192.168.10.60"}
            notes = "High source-IP entropy SYN flood simulating spoofed sources."

        elif scenario == "udp_amplification":
            # 50 large UDP responses from NTP (123) and DNS (53) reflectors; no requests visible
            big_payload = b"A" * 512
            for i in range(50):
                src_ip = f"198.51.100.{100 + (i % 5)}"
                reflector_port = 123 if i % 2 == 0 else 53
                frame = build_eth_ipv4_udp_frame(
                    src_ip,
                    "192.168.10.70",
                    reflector_port,
                    50500,
                    payload=big_payload,
                )
                writer.write_packet(base_ts + i * 0.06, frame)
            expected = ["ddos"]
            entities = {"dst_ip": "192.168.10.70"}
            notes = "Reflector-port UDP responses without outbound requests (one-way visibility)."

        elif scenario == "port_scan_vertical":
            # 1 source probing 30 distinct ports on 1 target host
            for i in range(30):
                frame = build_eth_ipv4_tcp_frame(
                    "198.51.100.88",
                    "192.168.10.20",
                    51000 + i,
                    20 + i * 5,
                    flags=TH_SYN,
                )
                writer.write_packet(base_ts + i * 0.1, frame)
            expected = ["scanning"]
            entities = {"src_ip": "198.51.100.88", "dst_ip": "192.168.10.20"}
            notes = "Vertical TCP SYN scan across 30 destination ports."

        elif scenario == "port_scan_horizontal":
            # 1 source probing port 22 across 20 distinct destination hosts
            for i in range(20):
                frame = build_eth_ipv4_tcp_frame(
                    "198.51.100.89",
                    f"192.168.10.{100 + i}",
                    52000 + i,
                    22,
                    flags=TH_SYN,
                )
                writer.write_packet(base_ts + i * 0.15, frame)
            expected = ["scanning"]
            entities = {"src_ip": "198.51.100.89", "dst_ip": "multiple"}
            notes = "Horizontal TCP SYN scan on port 22 across 20 hosts."

        elif scenario == "beaconing_jittered":
            # 12 C2 beacons every 3.0s with +/- 10% jitter and consistent small payloads
            t = base_ts + 1.0
            for i in range(12):
                jitter = rng.uniform(-0.25, 0.25)
                frame = build_eth_ipv4_tcp_frame(
                    "10.10.5.42",
                    "203.0.113.77",
                    49152 + (i % 4),
                    8443,
                    flags=TH_ACK | TH_PSH,
                    payload=b"beacon-hb-01" + (b"\x00" * 20),
                )
                writer.write_packet(t, frame)
                t += 3.0 + jitter
            expected = ["beaconing"]
            entities = {"src_ip": "10.10.5.42", "dst_ip": "203.0.113.77"}
            notes = "Jittered periodic outbound C2 beacons toward 203.0.113.77:8443."

        elif scenario == "dga_dns":
            # 12 high-entropy digit-mixed DNS queries + NXDOMAIN responses
            dga_domains = [
                "x9q7z4k2m8p5v3w1.bad-c2.net",
                "k3m9p2x7q4w8z1v6.bad-c2.net",
                "r7t4n8b2v6c9x1z3.evil-dga.org",
                "q2w8e4r9t5y1u7i3.evil-dga.org",
                "m6n3b9v2c8x4z1a7.malware-dns.info",
                "p5o9i3u7y2t6r4e8.malware-dns.info",
                "z1x8c3v6b9n2m5k4.bad-c2.net",
                "h4j9k2l7p3o6i1u8.evil-dga.org",
                "f7g2d9s4a1q6w3e8.malware-dns.info",
                "v5b8n1m4k7j2h9g3.bad-c2.net",
                "c3x7z9a2s6d8f1g4.evil-dga.org",
                "t8y2u6i9o3p5l1k7.malware-dns.info",
            ]
            for i, qname in enumerate(dga_domains):
                ts = base_ts + i * 0.3
                q_frame = build_eth_ipv4_udp_frame(
                    "10.10.5.90",
                    "8.8.8.8",
                    55000 + i,
                    53,
                    payload=_dns_query_bytes(qname, txid=100 + i),
                )
                r_frame = build_eth_ipv4_udp_frame(
                    "8.8.8.8",
                    "10.10.5.90",
                    53,
                    55000 + i,
                    payload=_dns_response_bytes(
                        qname, rcode=dpkt.dns.DNS_RCODE_NXDOMAIN, txid=100 + i
                    ),
                )
                writer.write_packet(ts, q_frame)
                writer.write_packet(ts + 0.02, r_frame)
            expected = ["dga_dns"]
            entities = {"src_ip": "10.10.5.90", "dst_ip": "8.8.8.8"}
            notes = "High-entropy DGA DNS queries with NXDOMAIN responses."

        elif scenario == "dns_tunnel":
            # 12 long-label TXT queries to a single registered domain
            for i in range(12):
                chunk = "".join(rng.choice("0123456789abcdef") for _ in range(36))
                qname = f"{chunk}.s{i}.data.exfil-tun.com"
                q_frame = build_eth_ipv4_udp_frame(
                    "10.10.5.95",
                    "8.8.4.4",
                    56000 + i,
                    53,
                    payload=_dns_query_bytes(qname, qtype=dpkt.dns.DNS_TXT, txid=200 + i),
                )
                writer.write_packet(base_ts + i * 0.25, q_frame)
            expected = ["dga_dns"]
            entities = {"src_ip": "10.10.5.95", "dst_ip": "8.8.4.4"}
            notes = "One-way DNS TXT tunnelling queries (no DNS responses visible)."

        elif scenario == "exfiltration":
            # 160 large one-way outbound packets over ~6.4s (~200 KB total)
            for i in range(160):
                payload = b"EXFIL" + bytes([i & 0xFF]) * (1150 + (i % 120))
                frame = build_eth_ipv4_tcp_frame(
                    "10.10.5.77",
                    "198.51.100.200",
                    54000,
                    9000,
                    flags=TH_ACK | TH_PSH,
                    payload=payload,
                )
                writer.write_packet(base_ts + i * 0.04, frame)
            expected = ["exfiltration"]
            entities = {"src_ip": "10.10.5.77", "dst_ip": "198.51.100.200"}
            notes = "Sustained one-way outbound data transfer without inbound return traffic."

        elif scenario == "encrypted_malware":
            # TLS ClientHello matching reference JA3 in data/ja3_blocklist.csv + TLS app records
            ch_bytes = _build_reference_client_hello("update-check.example.invalid")
            writer.write_packet(
                base_ts,
                build_eth_ipv4_tcp_frame(
                    "10.10.5.88",
                    "203.0.113.199",
                    55100,
                    443,
                    flags=TH_ACK | TH_PSH,
                    payload=ch_bytes,
                ),
            )
            for i in range(4):
                app_rec = b"\x17\x03\x03\x00\x20" + (b"\xab" * 32)
                writer.write_packet(
                    base_ts + (i + 1) * 0.15,
                    build_eth_ipv4_tcp_frame(
                        "10.10.5.88",
                        "203.0.113.199",
                        55100,
                        443,
                        flags=TH_ACK | TH_PSH,
                        payload=app_rec,
                    ),
                )
            expected = ["encrypted_malware"]
            entities = {"src_ip": "10.10.5.88", "dst_ip": "203.0.113.199"}
            notes = "TLS ClientHello matching EXAMPLE JA3 blocklist entry (no decryption)."

        elif scenario == "benign_background":
            # Normal bidirectional HTTPS + normal DNS browsing
            normal_domains = [
                "www.wikipedia.org",
                "docs.python.org",
                "api.github.com",
                "cdn.example.com",
                "news.ycombinator.com",
                "status.cloud.google.com",
            ]
            for i, dom in enumerate(normal_domains):
                ts = base_ts + i * 0.6
                writer.write_packet(
                    ts,
                    build_eth_ipv4_udp_frame(
                        "10.10.1.10",
                        "1.1.1.1",
                        53000 + i,
                        53,
                        payload=_dns_query_bytes(dom, txid=300 + i),
                    ),
                )
                writer.write_packet(
                    ts + 0.015,
                    build_eth_ipv4_udp_frame(
                        "1.1.1.1",
                        "10.10.1.10",
                        53,
                        53000 + i,
                        payload=_dns_response_bytes(dom, txid=300 + i),
                    ),
                )
            # Normal bidirectional TCP HTTPS flows to 2 servers
            for i in range(16):
                ts = base_ts + i * 0.25
                dst = "93.184.216.34" if i % 2 == 0 else "151.101.1.69"
                sport = 41000 + (i % 2)
                writer.write_packet(
                    ts,
                    build_eth_ipv4_tcp_frame(
                        "10.10.1.10",
                        dst,
                        sport,
                        443,
                        flags=TH_SYN if i < 2 else (TH_ACK | TH_PSH),
                        payload=b"" if i < 2 else (b"GET /index.html" + b"0" * (120 + i * 17)),
                    ),
                )
                writer.write_packet(
                    ts + 0.03,
                    build_eth_ipv4_tcp_frame(
                        dst,
                        "10.10.1.10",
                        443,
                        sport,
                        flags=(TH_SYN | TH_ACK) if i < 2 else TH_ACK,
                        payload=b"" if i < 2 else (b"HTTP/1.1 200 OK" + b"x" * (400 + i * 25)),
                    ),
                )
            expected = []
            entities = {"src_ip": "10.10.1.10"}
            notes = "Benign HTTP/HTTPS and normal DNS traffic; expected zero threat alerts."

        elif scenario == "benign_periodic":
            # Periodic NTP traffic (port 123) every 3.0s — matches benign_allowlist.yaml
            t = base_ts + 1.0
            for _i in range(12):
                writer.write_packet(
                    t,
                    build_eth_ipv4_udp_frame(
                        "10.10.1.20",
                        "129.6.15.28",
                        123,
                        123,
                        payload=b"\x1b" + (b"\x00" * 47),
                    ),
                )
                t += 3.0 + rng.uniform(-0.05, 0.05)
            expected = []
            entities = {"src_ip": "10.10.1.20", "dst_ip": "129.6.15.28"}
            notes = "Benign periodic NTP clock synchronization (port 123 allowlisted)."

    manifest_path = _write_manifest(
        pcap_path,
        scenario=scenario,
        expected_threat_classes=expected,
        packet_count=writer.packets_written,
        notes=notes,
        key_entities=entities,
    )
    return pcap_path, manifest_path


def generate_all(out_dir: Path, *, seed: int = 42) -> list[tuple[Path, Path]]:
    """Generate all synthetic PCAPs and manifests into out_dir."""
    return [generate_scenario(name, out_dir, seed=seed) for name in SCENARIO_NAMES]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate UMBRA synthetic PCAPs (FILE ONLY)")
    parser.add_argument("--out-dir", type=Path, default=Path("data/samples"))
    parser.add_argument("--scenario", choices=[*SCENARIO_NAMES, "all"], default="all")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)

    if args.scenario == "all":
        results = generate_all(args.out_dir, seed=args.seed)
        for pcap_p, man_p in results:
            print(f"Generated {pcap_p} + {man_p}")
    else:
        pcap_p, man_p = generate_scenario(args.scenario, args.out_dir, seed=args.seed)
        print(f"Generated {pcap_p} + {man_p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
