# UMBRA — Passive Threat Intelligence for One-Way Networks

UMBRA is a passive, read-only, streaming network threat-detection prototype built for problem statement **P15: AI-Based Detection of Cyber Threats in Unidirectional IP Traffic**.

## Design Principles

- **Strictly Passive (C1):** Read-only ingest with zero outbound packets, probes, active DNS lookups, or handshake completions.
- **Metadata Only (C2):** TLS and QUIC sessions are analyzed from unencrypted handshake/packet metadata only — never decrypted.
- **Streaming Pipeline (C3):** Incremental packet-by-packet processing via bounded asyncio queues with measured latency and backpressure visibility.
- **Unidirectional Awareness (R4):** Flow keys are directional as observed; missing return paths are explicitly recorded as visibility notes and reflected in confidence scores.

## Quick Start

> **Note:** UMBRA is under active milestone development. Use the cross-platform runner [scripts/dev.py](scripts/dev.py) on Windows, macOS, and Linux (the [Makefile](Makefile) remains available as an optional shortcut on POSIX systems).

### Setup

```bash
python scripts/dev.py setup
```

### Run (Development)

Run both backend (`127.0.0.1:8000`) and frontend (`127.0.0.1:5173`) together:

```bash
python scripts/dev.py run-all
```

Or start them individually:

```bash
python scripts/dev.py run-backend --reload
python scripts/dev.py run-frontend
```

### Checks & Benchmarks

```bash
python scripts/dev.py lint
python scripts/dev.py typecheck
python scripts/dev.py test
python scripts/dev.py bench
```

## Defined Throughput Target (Constraint C4)

Measured via `python scripts/dev.py bench` ([bench/run_benchmark.py](bench/run_benchmark.py)) replaying mixed synthetic captures (`bench/generate_load.py`, 3 repeats per profile) at `max` speed on this Windows 10 host (Intel64 6c/8t, 7.69 GB RAM, Python 3.10.11):

- **Sustained Throughput Demonstrated (`bench_large`, 75,000 packets / 26.18 MB):** **14,116.5 packets/sec** (**39.54 Mbps**, **29.2 flows/sec** median) with **0** dropped packets and **0** backpressure events.
- **Peak Flow-Creation Rate (`bench_small`, 5,000 packets):** **178.0 flows/sec** (**5,742.4 packets/sec**, **16.06 Mbps** median).
- **Bounded Latency & Memory:** `p95` alert latency **94.00 ms – 259.20 ms** across profiles; peak RSS **62.5 MB** (under the 2 GB Rule R7 budget). Full results in [docs/benchmark.md](docs/benchmark.md).

## Limitations

- Read-only passive monitoring cannot request retransmissions, send RST/block packets, or verify bidirectional state when only one link direction is mirrored.
- Encrypted payload contents (TLS/QUIC) are never inspected or decrypted.
- Detailed model, benchmark, and dataset limitations will be documented in `docs/limitations.md` as milestones progress.
