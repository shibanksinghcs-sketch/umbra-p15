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

## Limitations

- Read-only passive monitoring cannot request retransmissions, send RST/block packets, or verify bidirectional state when only one link direction is mirrored.
- Encrypted payload contents (TLS/QUIC) are never inspected or decrypted.
- Detailed model, benchmark, and dataset limitations will be documented in `docs/limitations.md` as milestones progress.
