"""Streaming SYNTHETIC benchmark load generator (FILE ONLY, never transmits on an interface)."""

from __future__ import annotations

import argparse
import json
import random
from dataclasses import dataclass
from pathlib import Path

import dpkt
from scripts.pcap_writer import (
    StreamingPcapWriter,
    build_eth_ipv4_tcp_frame,
    build_eth_ipv4_udp_frame,
)

from app.schemas.packet import TH_ACK, TH_PSH, TH_SYN


@dataclass(frozen=True, slots=True)
class LoadProfile:
    """Configuration for a synthetic mixed-traffic benchmark capture."""

    name: str
    packet_count: int
    seed: int = 1337


DEFAULT_PROFILES: dict[str, LoadProfile] = {
    "small": LoadProfile(name="bench_small", packet_count=5_000, seed=101),
    "medium": LoadProfile(name="bench_medium", packet_count=25_000, seed=202),
    "large": LoadProfile(name="bench_large", packet_count=75_000, seed=303),
}


def _dns_query(qname: str, qtype: int, txid: int) -> bytes:
    return bytes(
        dpkt.dns.DNS(
            id=txid & 0xFFFF,
            qr=dpkt.dns.DNS_Q,
            qd=[dpkt.dns.DNS.Q(name=qname, type=qtype)],
        )
    )


def _dns_resp(qname: str, rcode: int, txid: int) -> bytes:
    return bytes(
        dpkt.dns.DNS(
            id=txid & 0xFFFF,
            qr=dpkt.dns.DNS_R,
            rcode=rcode,
            qd=[dpkt.dns.DNS.Q(name=qname, type=dpkt.dns.DNS_A)],
        )
    )


def generate_mixed_capture(
    out_dir: Path,
    profile: LoadProfile,
) -> tuple[Path, Path]:
    """Stream-write a mixed benign + attack SYNTHETIC PCAP and JSON manifest to disk."""
    out_dir.mkdir(parents=True, exist_ok=True)
    pcap_path = out_dir / f"{profile.name}.pcap"
    manifest_path = out_dir / f"{profile.name}.manifest.json"
    rng = random.Random(profile.seed)

    # Pre-build reusable raw Ethernet frames to avoid Python object churn at 75k+ pkts
    benign_http_reqs = [
        build_eth_ipv4_tcp_frame(
            f"10.20.1.{(i % 20) + 10}",
            f"93.184.216.{(i % 4) + 30}",
            40000 + (i % 200),
            443,
            flags=TH_ACK | TH_PSH,
            payload=b"GET /app/data HTTP/1.1\r\n" + (b"B" * 160),
        )
        for i in range(64)
    ]
    benign_http_resps = [
        build_eth_ipv4_tcp_frame(
            f"93.184.216.{(i % 4) + 30}",
            f"10.20.1.{(i % 20) + 10}",
            443,
            40000 + (i % 200),
            flags=TH_ACK,
            payload=b"HTTP/1.1 200 OK\r\n" + (b"C" * 512),
        )
        for i in range(64)
    ]
    benign_dns = [
        build_eth_ipv4_udp_frame(
            f"10.20.1.{(i % 10) + 10}",
            "1.1.1.1",
            53000 + i,
            53,
            payload=_dns_query(dom, dpkt.dns.DNS_A, 100 + i),
        )
        for i, dom in enumerate(
            (
                "www.wikipedia.org",
                "docs.python.org",
                "api.github.com",
                "cdn.example.com",
                "status.cloud.google.com",
                "pypi.org",
            )
        )
    ]
    syn_flood_frames = [
        build_eth_ipv4_tcp_frame(
            f"203.0.{(i % 40) + 1}.{(i * 3) % 240 + 1}",
            "192.168.50.10",
            30000 + (i % 1000),
            80,
            flags=TH_SYN,
        )
        for i in range(64)
    ]
    scan_frames = [
        build_eth_ipv4_tcp_frame(
            "198.51.100.77",
            "192.168.50.20",
            51000 + i,
            100 + i * 7,
            flags=TH_SYN,
        )
        for i in range(40)
    ]
    beacon_frame = build_eth_ipv4_tcp_frame(
        "10.20.5.99",
        "203.0.113.88",
        49500,
        8443,
        flags=TH_ACK | TH_PSH,
        payload=b"beacon-hb-" + (b"\x00" * 30),
    )
    dga_q_frames = [
        build_eth_ipv4_udp_frame(
            "10.20.5.111",
            "8.8.8.8",
            55000 + i,
            53,
            payload=_dns_query(q, dpkt.dns.DNS_A, 500 + i),
        )
        for i, q in enumerate(
            (
                "x9q7z4k2m8p5v3w1.bad-c2.net",
                "k3m9p2x7q4w8z1v6.bad-c2.net",
                "r7t4n8b2v6c9x1z3.evil-dga.org",
                "q2w8e4r9t5y1u7i3.evil-dga.org",
                "m6n3b9v2c8x4z1a7.malware-dns.info",
                "p5o9i3u7y2t6r4e8.malware-dns.info",
            )
        )
    ]
    dga_r_frames = [
        build_eth_ipv4_udp_frame(
            "8.8.8.8",
            "10.20.5.111",
            53,
            55000 + i,
            payload=_dns_resp(q, dpkt.dns.DNS_RCODE_NXDOMAIN, 500 + i),
        )
        for i, q in enumerate(
            (
                "x9q7z4k2m8p5v3w1.bad-c2.net",
                "k3m9p2x7q4w8z1v6.bad-c2.net",
                "r7t4n8b2v6c9x1z3.evil-dga.org",
                "q2w8e4r9t5y1u7i3.evil-dga.org",
                "m6n3b9v2c8x4z1a7.malware-dns.info",
                "p5o9i3u7y2t6r4e8.malware-dns.info",
            )
        )
    ]

    base_ts = 1_700_100_000.0
    next_beacon_ts = base_ts + 1.0
    last_ts = base_ts
    total_bytes = 0

    with StreamingPcapWriter(pcap_path) as writer:
        for idx in range(profile.packet_count):
            # Advance synthetic capture clock across ~40s so multiple 5s & 60s windows fire
            ts = base_ts + (idx * (40.0 / max(profile.packet_count, 1)))
            last_ts = ts

            if ts >= next_beacon_ts:
                frame = beacon_frame
                next_beacon_ts += 2.5 + rng.uniform(-0.1, 0.1)
            elif idx % 20 == 0 or idx % 20 == 1:
                frame = syn_flood_frames[idx % len(syn_flood_frames)]
            elif idx % 50 == 5:
                frame = scan_frames[(idx // 50) % len(scan_frames)]
            elif idx % 100 == 10:
                frame = dga_q_frames[(idx // 100) % len(dga_q_frames)]
            elif idx % 100 == 11:
                frame = dga_r_frames[(idx // 100) % len(dga_r_frames)]
            elif idx % 37 == 0:
                frame = benign_dns[idx % len(benign_dns)]
            elif idx % 2 == 0:
                frame = benign_http_reqs[idx % len(benign_http_reqs)]
            else:
                frame = benign_http_resps[idx % len(benign_http_resps)]

            writer.write_packet(ts, frame)
            total_bytes += len(frame)

    manifest = {
        "scenario": profile.name,
        "pcap_file": pcap_path.name,
        "data_origin": "SYNTHETIC",
        "packet_count": writer.packets_written,
        "wire_bytes": total_bytes,
        "file_bytes": pcap_path.stat().st_size,
        "capture_duration_sec": round(last_ts - base_ts, 3),
        "expected_threat_classes": ["ddos", "scanning", "beaconing", "dga_dns"],
        "notes": "Mixed benign + attack synthetic load for throughput/latency benchmarking.",
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return pcap_path, manifest_path


def generate_benchmark_loads(
    out_dir: Path,
    size_names: list[str] | None = None,
) -> list[tuple[Path, Path]]:
    """Generate selected load profiles into out_dir."""
    names = size_names or ["small", "medium", "large"]
    results: list[tuple[Path, Path]] = []
    for name in names:
        profile = DEFAULT_PROFILES[name]
        results.append(generate_mixed_capture(out_dir, profile))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate synthetic mixed-traffic PCAPs for UMBRA benchmarks (FILE ONLY)."
    )
    parser.add_argument("--out-dir", type=Path, default=Path("data/samples/bench"))
    parser.add_argument(
        "--sizes",
        nargs="+",
        choices=list(DEFAULT_PROFILES.keys()),
        default=["small", "medium", "large"],
    )
    args = parser.parse_args(argv)

    for pcap_path, manifest_path in generate_benchmark_loads(args.out_dir, args.sizes):
        size_mb = pcap_path.stat().st_size / (1024 * 1024)
        print(f"Generated {pcap_path} ({size_mb:.2f} MB) + {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
