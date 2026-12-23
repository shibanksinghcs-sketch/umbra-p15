# UMBRA System Architecture

UMBRA is a passive, read-only, single-host streaming threat-detection prototype designed for one-way network monitoring enclaves (passive mirror ports or hardware data diodes).

## 1. End-to-End Streaming Pipeline

```mermaid
flowchart LR
    subgraph Ingest ["Ingest & Parsing (Read-Only)"]
        SRC["PacketSource<br/>PcapReplaySource (pcap/pcapng)"]
        PAR["PacketParser (dpkt)<br/>IPv4/IPv6, TCP/UDP/DNS/TLS/QUIC<br/>JA3 / JA3S / JA4 (no decrypt)"]
        Q["Bounded asyncio.Queue<br/>QUEUE_MAXSIZE=10000"]
    end

    subgraph Stream ["Incremental Analytics (Event Time)"]
        FT["FlowTable (LRU, directional 5-tuple)<br/>reverse_seen, IAT stats, seq N=20"]
        WM["WindowManager<br/>tumbling_5s & sliding_60s<br/>global / src / dst / pair_port"]
        FE["FeatureExtractors &<br/>BaselineTracker (EWMA)"]
    end

    subgraph Detect ["Detection & Scoring"]
        REG["DetectorRegistry<br/>ddos, scanning, beaconing,<br/>dga_dns, exfiltration, encrypted_malware"]
        AGG["AlertAggregator<br/>dedupe, merge, cooldown, escalate"]
    end

    subgraph Persist ["Persistence & Serving (127.0.0.1)"]
        DB[("SQLite (SQLAlchemy)<br/>StorageRepository")]
        WS["WebSocketHub<br/>/ws/alerts, /ws/stats"]
        API["FastAPI REST API<br/>/api/* + /api/reports/*.{json,html}"]
        UI["React + TypeScript + Vite<br/>5-Page SOC Dashboard"]
    end

    SRC --> PAR --> Q --> FT --> WM --> FE --> REG --> AGG
    AGG --> DB
    AGG --> WS
    FT --> DB
    DB --> API
    API --> UI
    WS --> UI
```

## 2. Module Responsibilities

| Layer | Directory | Key Files & Responsibility |
|---|---|---|
| **Core & Session Runner** | `backend/app/core/` | `config.py` (env/`.env` Pydantic settings), `logging.py` (payload-redacting structured JSON logs), `session_manager.py` (wires pipeline, windows, registry, aggregator, DB, WS, latency percentiles, report building). |
| **Ingest** | `backend/app/ingest/` | `base.py` (`PacketSource` protocol), `pcap_source.py` (lazy generator supporting `pcap` and `pcapng`, `1x`/`10x`/`max`, pause/resume/stop), `pipeline.py` (`StreamingPipeline` with bounded `asyncio.Queue`, backpressure & drop counters). |
| **Parsing** | `backend/app/parsing/` | `parser.py` (`dpkt`-based decoder supporting Ethernet, VLAN 802.1Q/1ad, SLL/SLL2, Raw IP, Loopback, IPv4/IPv6, TCP/UDP/DNS/TLS/QUIC, GREASE-filtered JA3/JA3S/JA4, malformed/fragmented skip counters). |
| **Flow Tracking** | `backend/app/flows/` | `table.py` (directional 5-tuple `FlowTable`, idle 30s / active 120s timeouts, LRU eviction counter, `reverse_seen` detection, Welford IAT statistics, first-20 packet sequence). |
| **Windowing** | `backend/app/windows/` | `manager.py` (event-time driven `tumbling_5s` and `sliding_60s` windows across `global`, `src`, `dst`, `pair_port` scopes — replay-speed invariant). |
| **Features & Baselines** | `backend/app/features/` | `extractors.py` (entropy, DNS lexical, FFT periodicity, packet-size stats, 9-element DGA ML vector), `ewma.py` (`BaselineTracker` per-host & per-subnet EWMA with warm-up). |
| **Detectors** | `backend/app/detectors/` | `base.py` (`Detector` protocol + `build_alert`), `registry.py` (config-driven enable/disable), `ddos.py`, `scanning.py`, `beaconing.py`, `dga_dns.py`, `dga_ml.py` (optional RF hook), `exfiltration.py`, `encrypted_malware.py`. |
| **Alerting & Scoring** | `backend/app/alerts/` | `scoring.py` (visibility-aware weighted confidence calculation), `aggregator.py` (bucket deduplication, evidence merging, cooldown, severity escalation). |
| **Storage** | `backend/app/storage/` | `models.py` (SQLAlchemy ORM: `sessions`, `alerts`, `evidence`, `flows_summary`, `metrics_snapshots`, `config_snapshots`), `repository.py` (swappable protocol), `sqlite_repo.py` (indexed queries & retention enforcement). |
| **Reporting** | `backend/app/reporting/` | `html_report.py` (escaped, zero-external-asset printable HTML report renderer). |
| **REST & WebSocket API** | `backend/app/api/` | `health.py`, `sessions.py` (upload magic-byte/size/ext + mandatory `data_origin` validation), `alerts.py`, `flows.py`, `telemetry.py` (`/stats`, `/metrics`, `/benchmark`), `reports.py` (`.json`, `.html`), `ws.py`. |
| **Frontend** | `frontend/src/` | React 19 + TypeScript + Vite + Tailwind v4 + Recharts + `lucide-react` + locally bundled `@fontsource/inter` & `@fontsource/jetbrains-mono`. Route-level `React.lazy` code splitting across 5 pages. |

## 3. Passive-Only & Security Boundaries

- **Zero return path:** `backend/tests/unit/test_passive_static.py` statically verifies that passive modules (`ingest`, `parsing`, `flows`, `windows`, `features`, `detectors`, `alerts`, `schemas`) contain no outbound socket sends, DNS lookups, or HTTP client imports.
- **No payload decryption:** Encrypted TLS/QUIC payloads are never inspected or decrypted.
- **Local-only default binding:** Uvicorn binds to `127.0.0.1:8000` with strict CORS allowlisting local frontend origins (`http://127.0.0.1:5173`, `http://localhost:5173`).
- **Safe uploads:** Enforces `.pcap`/`.pcapng` extensions, PCAP/PCAPNG magic bytes, size limit (`MAX_UPLOAD_MB`), UUID filenames inside `UPLOAD_DIR`, and mandatory explicit `data_origin` (`REAL_CAPTURE` | `SYNTHETIC`).
- **XSS-safe reports:** HTML session reports escape all untrusted fields (filenames, DNS query names, SNI, descriptions, visibility notes) with `html.escape(..., quote=True)`.
