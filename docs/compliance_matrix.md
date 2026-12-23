# UMBRA Compliance Matrix

Status legend (per Rule R1):
- `NOT_STARTED` — Not yet implemented.
- `IMPLEMENTED_UNVERIFIED` — Implemented, awaiting passing test verification.
- `VERIFIED` — Implemented and verified by passing tests run in this repository.

## Mandatory Constraints (C1–C5)

| ID | Requirement | Component | File(s) | Test(s) | Status |
|---|---|---|---|---|---|
| C1 | Read-only ingest; no outbound packets, DNS lookups, probes, or handshakes | Ingest & Detectors | `backend/app/{ingest,parsing,flows,windows,features,detectors,alerts}/` | [test_passive_static.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/unit/test_passive_static.py) | `VERIFIED` |
| C2 | No payload decryption; TLS/QUIC metadata only | Parser & Encrypted Malware Detector | `backend/app/parsing/parser.py`, `backend/app/detectors/encrypted_malware.py` | [test_parser.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/unit/test_parser.py), [test_detectors_p5_p6.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/unit/test_detectors_p5_p6.py), [test_m4_end_to_end.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/e2e/test_m4_end_to_end.py) | `VERIFIED` |
| C3 | Streaming incremental processing with bounded latency | Pipeline, Queues, WindowManager, Metrics API | `backend/app/ingest/`, `backend/app/flows/`, `backend/app/windows/`, `backend/app/api/telemetry.py`, `docs/latency.md` | [test_streaming_memory.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/integration/test_streaming_memory.py), [test_window_manager.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/unit/test_window_manager.py), [test_api_m5.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/integration/test_api_m5.py) | `VERIFIED` |
| C4 | Defined & measured throughput target (flows/sec, Mbps) | Benchmark Harness | `bench/{generate_load,run_benchmark}.py`, `docs/benchmark.{md,json}`, `README.md` | `python scripts/dev.py bench` (`bench_large`: 14,863.9 pps / 41.63 Mbps / 66.17 MB max RSS; `bench_small`: 167.8 flows/sec) | `VERIFIED` |
| C5 | Standardized alert schema (timestamp, flow ID, class, confidence, evidence) | Alert Schema & Aggregator | `backend/app/schemas/alert.py`, `docs/alert_schema.json` | [test_detectors_p1_p4.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/unit/test_detectors_p1_p4.py), [test_m4_end_to_end.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/e2e/test_m4_end_to_end.py) | `VERIFIED` |

## Threat Classes (a–f)

| ID | Threat Class | Detector / Component | File(s) | Test(s) | Status |
|---|---|---|---|---|---|
| a | Volumetric / protocol DDoS (SYN flood, UDP amplification, spoofed-source) | P1 DDoS Detector | `backend/app/detectors/ddos.py` | [test_detectors_p1_p4.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/unit/test_detectors_p1_p4.py), [test_m4_end_to_end.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/e2e/test_m4_end_to_end.py) | `VERIFIED` |
| b | Botnet C2 beaconing (periodicity, inter-arrival, jitter) | P3 Beaconing Detector | `backend/app/detectors/beaconing.py`, `data/benign_allowlist.yaml` | [test_detectors_p1_p4.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/unit/test_detectors_p1_p4.py), [test_m4_end_to_end.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/e2e/test_m4_end_to_end.py) | `VERIFIED` |
| c | DGA domains and DNS tunnelling | P4 DGA/DNS Detector + ML trainer/hook | `backend/app/detectors/{dga_dns,dga_ml}.py`, `ml/train_dga.py` | Lexical/rule verified in [test_detectors_p1_p4.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/unit/test_detectors_p1_p4.py) & [test_m4_end_to_end.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/e2e/test_m4_end_to_end.py); `ml/train_dga.py` exits `2` with dataset instructions when public data absent (no RF model trained yet) | `IMPLEMENTED_UNVERIFIED` |
| d | Malware in encrypted sessions (TLS/QUIC metadata, JA3/JA3S/JA4) | P6 Encrypted Malware Detector | `backend/app/detectors/encrypted_malware.py`, `data/ja3_blocklist.csv`, `backend/app/parsing/parser.py` | [test_parser.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/unit/test_parser.py), [test_detectors_p5_p6.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/unit/test_detectors_p5_p6.py), [test_m4_end_to_end.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/e2e/test_m4_end_to_end.py) | `VERIFIED` |
| e | Reconnaissance and port scanning (horizontal/vertical) | P2 Scanning Detector | `backend/app/detectors/scanning.py` | [test_detectors_p1_p4.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/unit/test_detectors_p1_p4.py), [test_m4_end_to_end.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/e2e/test_m4_end_to_end.py) | `VERIFIED` |
| f | Data exfiltration (asymmetric flow volume, byte ratios) | P5 Exfiltration Detector | `backend/app/detectors/exfiltration.py`, `data/benign_allowlist.yaml` | [test_detectors_p5_p6.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/unit/test_detectors_p5_p6.py), [test_m4_end_to_end.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/e2e/test_m4_end_to_end.py) | `VERIFIED` |

## Deliverables & Differentiators

| ID | Item | Component | File(s) | Test(s) | Status |
|---|---|---|---|---|---|
| DEL-1 | Streaming ingest, parsing, flow table, feature extraction, inference, alerts | Backend Pipeline | `backend/app/{ingest,parsing,flows,windows,features,detectors,alerts}/` | All 6 detectors + streaming pipeline passing | `VERIFIED` |
| DEL-2 | Documentation of models, features, scoring, latency, validation, limitations | Documentation | `docs/{architecture,features,models,scoring,latency,limitations,demo_script,validation,benchmark}.md`, `docs/alert_schema.json` | All docs generated/aligned with code; `validation.md` honestly marks ML public-data & real-capture runs `NOT RUN` | `VERIFIED` |
| DEL-3 | Visualization dashboard of live/replayed detections with severity & confidence | Frontend Dashboard | `frontend/src/` | `tsc --noEmit`, `vitest run` (6 passed), `vite build` (code-split, zero chunk warning), Vite proxy HTTP smoke test | `VERIFIED` |
| DEL-4 | Local API, persistence, session control, metrics, report export | Backend API, Storage & Reporting | `backend/app/{api,storage,reporting}/`, `backend/app/core/session_manager.py` | [test_storage_repo.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/unit/test_storage_repo.py), [test_api_m5.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/integration/test_api_m5.py) (incl. HTML report + XSS escape), [test_m5_upload_ws_e2e.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/e2e/test_m5_upload_ws_e2e.py) (direct binary `.pdf` omitted in favor of print-ready HTML) | `VERIFIED` |
| D1 | Visibility-aware confidence scoring | Scoring & Detectors | `backend/app/alerts/scoring.py`, `docs/scoring.md` | P1–P6 unit + e2e tests + UI confidence breakdown verified | `VERIFIED` |
| D2 | Evidence timeline & feature-vs-threshold charts | Alert Schema & Frontend | `backend/app/schemas/alert.py`, `frontend/src/pages/AlertDetailPage.tsx` | Alert schema + `FeatureThresholdChart` + timeline in `AlertDetailPage.tsx` | `VERIFIED` |
| D3 | Streaming adaptive EWMA baselines with warm-up | Feature Extractors | `backend/app/features/ewma.py` | [test_ewma.py](file:///c:/Users/Shivank/Desktop/P15/backend/tests/unit/test_ewma.py) | `VERIFIED` |

## Foundation & Scaffolding (Milestone 1)

| ID | Item | Component | File(s) | Test(s) | Status |
|---|---|---|---|---|---|
| M1-1 | Project structure, `.env.example`, `pyproject.toml`, `Makefile` | Repo Scaffolding | `pyproject.toml`, `Makefile`, `.env.example` | `ruff`, `mypy`, `pytest` | `VERIFIED` |
| M1-2 | Config loader & payload-redacting structured JSON logging | Core | `backend/app/core/{config,logging}.py` | `backend/tests/unit/test_m1_foundation.py` | `VERIFIED` |
| M1-3 | FastAPI app with local-only default bind, strict CORS, `/api/health` | Health API | `backend/app/{main,api/health,schemas/health}.py` | `backend/tests/unit/test_m1_foundation.py` | `VERIFIED` |
| M1-4 | React + TypeScript + Vite + Tailwind dark shell with 5 route pages | Frontend Shell | `frontend/src/` | `npm run typecheck && npm run build` | `VERIFIED` |

## Ingest, Parsing, FlowTable & Streaming (Milestone 2)

| ID | Item | Component | File(s) | Test(s) | Status |
|---|---|---|---|---|---|
| M2-1 | Cross-platform task runner & updated README | Tooling | `scripts/dev.py`, `README.md` | `python scripts/dev.py lint/typecheck/test/bench` | `VERIFIED` |
| M2-2 | `PacketSource` protocol & lazy `PcapReplaySource` (pcap + pcapng, 1x/10x/max, pause/resume/stop) | Ingest | `backend/app/ingest/{base,pcap_source}.py` | `backend/tests/integration/test_ingest_pipeline.py` | `VERIFIED` |
| M2-3 | `dpkt`-based `PacketParser` (Ethernet, 802.1Q/1ad VLAN, SLL/SLL2, Raw IP, Loopback, IPv4/IPv6, TCP/UDP/DNS/TLS/QUIC, fragments, malformed counters) | Parsing | `backend/app/parsing/parser.py`, `backend/app/schemas/packet.py` | `backend/tests/unit/test_parser.py` | `VERIFIED` |
| M2-4 | Directional `FlowTable` (idle/active timeouts, LRU eviction, `reverse_seen`, first-20 packet sequence, Welford IAT stats) | Flows | `backend/app/flows/table.py` | `backend/tests/unit/test_flow_table.py` | `VERIFIED` |
| M2-5 | Bounded `asyncio.Queue` `StreamingPipeline` with backpressure/drop metrics & O(1) memory streaming replay | Streaming Pipeline | `backend/app/ingest/pipeline.py`, `scripts/pcap_writer.py` | `backend/tests/integration/{test_ingest_pipeline,test_streaming_memory}.py` | `VERIFIED` |
| M2-6 | Static check verifying zero outbound sockets, DNS resolution, or HTTP clients in passive modules | Passive Guarantee | `backend/app/{ingest,parsing,flows,schemas}/` | `backend/tests/unit/test_passive_static.py` | `VERIFIED` |

## Windows, Features & EWMA Baselines (Milestone 3)

| ID | Item | Component | File(s) | Test(s) | Status |
|---|---|---|---|---|---|
| M3-1 | Event-time `WindowManager` (tumbling 5s + sliding 60s across `global`, `src`, `dst`, `pair_port`) with LRU eviction & replay-speed invariance | Windows | `backend/app/windows/manager.py`, `backend/app/schemas/window.py` | `backend/tests/unit/test_window_manager.py` | `VERIFIED` |
| M3-2 | Streaming feature extractors (rates, SYN/ACK ratios, source-IP entropy, fan-out, IAT/FFT periodicity, packet size stats, DNS lexical, byte ratios) | Features | `backend/app/features/extractors.py` | `backend/tests/unit/test_window_manager.py` | `VERIFIED` |
| M3-3 | Per-host & per-subnet EWMA adaptive baselines with warm-up suppression | Baselines | `backend/app/features/ewma.py` | `backend/tests/unit/test_ewma.py` | `VERIFIED` |

## Detectors P1–P4, Alerting & Synthetic Ground-Truth (Milestone 4)

| ID | Item | Component | File(s) | Test(s) | Status |
|---|---|---|---|---|---|
| M4-1 | Detector protocol, registry & visibility-aware confidence scoring | Detectors & Scoring | `backend/app/detectors/{base,registry}.py`, `backend/app/alerts/scoring.py`, `docs/scoring.md` | `backend/tests/unit/test_detectors_p1_p4.py` | `VERIFIED` |
| M4-2 | P1–P4 Detectors (`ddos`, `scanning`, `beaconing`, `dga_dns`) + `data/benign_allowlist.yaml` | Detectors | `backend/app/detectors/{ddos,scanning,beaconing,dga_dns}.py`, `data/benign_allowlist.yaml` | `backend/tests/unit/test_detectors_p1_p4.py` | `VERIFIED` |
| M4-3 | `AlertAggregator` (dedupe, merge, cooldown, severity escalation) | Alerts | `backend/app/alerts/aggregator.py` | `backend/tests/unit/test_detectors_p1_p4.py` | `VERIFIED` |
| M4-4 | Pydantic v2 `Alert` schema & exported `docs/alert_schema.json` | Alert Schema | `backend/app/schemas/alert.py`, `docs/alert_schema.json` | `backend/tests/unit/test_detectors_p1_p4.py` | `VERIFIED` |
| M4-5 | File-only synthetic PCAP + JSON manifest generator & e2e ground-truth suite | Traffic Gen & E2E | `scripts/gen_traffic.py`, `backend/tests/e2e/test_m4_end_to_end.py` | `backend/tests/e2e/test_m4_end_to_end.py` | `VERIFIED` |
| M4-6 | Latency definition (`docs/latency.md`), spec archive (`docs/SPEC.md`), and limitations (`docs/limitations.md`) | Documentation | `docs/{latency,SPEC,limitations}.md` | Reviewed & aligned with `base.py` / `pipeline.py` | `VERIFIED` |

## Persistence, REST API, WebSockets & Latency Metrics (Milestone 5)

| ID | Item | Component | File(s) | Test(s) | Status |
|---|---|---|---|---|---|
| M5-1 | Swappable `StorageRepository` protocol & SQLite/SQLAlchemy implementation (`sessions`, `alerts`, `evidence`, `flows_summary`, `metrics_snapshots`, `config_snapshots`, indexes, retention) | Storage | `backend/app/storage/{models,repository,sqlite_repo}.py` | `backend/tests/unit/test_storage_repo.py` | `VERIFIED` |
| M5-2 | Background `SessionManager` wiring `StreamingPipeline`, `WindowManager`, `DetectorRegistry`, `AlertAggregator`, DB persistence, and WS broadcast | Core Session Runner | `backend/app/core/session_manager.py`, `backend/app/schemas/api.py` | `backend/tests/integration/test_api_m5.py`, `backend/tests/e2e/test_m5_upload_ws_e2e.py` | `VERIFIED` |
| M5-3 | REST API (`/api/sessions` + `pause/resume/stop`, `/api/samples`, `/api/alerts`, `/api/flows`, `/api/stats`, `/api/metrics`, `/api/reports/{session}.json`) & upload validation | API | `backend/app/api/{deps,sessions,alerts,flows,telemetry,reports}.py`, `backend/app/main.py` | `backend/tests/integration/test_api_m5.py` | `VERIFIED` |
| M5-4 | Real-time WebSocket endpoints (`/ws/alerts`, `/ws/stats`) & latency percentile (`p50/p95/p99`) instrumentation | WebSocket & Metrics | `backend/app/api/ws.py`, `backend/app/core/session_manager.py` | `backend/tests/e2e/test_m5_upload_ws_e2e.py`, `backend/tests/integration/test_api_m5.py` | `VERIFIED` |

## Frontend UI & Benchmark Harness (Phase 1)

| ID | Item | Component | File(s) | Test(s) | Status |
|---|---|---|---|---|---|
| P1-1 | Upload `data_origin` required (`REAL_CAPTURE` or `SYNTHETIC`), UI radio requirement | API & Frontend | `backend/app/api/sessions.py`, `frontend/src/pages/AnalysisWorkspacePage.tsx` | `backend/tests/integration/test_api_m5.py`, `frontend/src/__tests__/components.test.tsx` | `VERIFIED` |
| P1-2 | 5-page React + TypeScript + Tailwind + Recharts dashboard wired to REST & WebSocket APIs | Frontend UI | `frontend/src/{pages,components,charts,api,hooks}/` | `npm run typecheck`, `npm run test` (5 passed), `npm run build` | `VERIFIED` |
| P1-3 | Streaming load generator (`bench/generate_load.py`) & reproducible benchmark harness (`bench/run_benchmark.py`) | Benchmarks | `bench/{generate_load,run_benchmark}.py`, `scripts/dev.py`, `docs/benchmark.{md,json}` | `python scripts/dev.py bench` | `VERIFIED` |

## Detectors P5 & P6 + JA3/JA3S/JA4 (Phase 2)

| ID | Item | Component | File(s) | Test(s) | Status |
|---|---|---|---|---|---|
| P2-1 | Real JA3, JA3S & JA4 computation in `PacketParser` with RFC 8701 GREASE filtering | Parsing | `backend/app/parsing/parser.py` | `backend/tests/unit/test_parser.py` (reference vector + GREASE test) | `VERIFIED` |
| P2-2 | P5 Exfiltration detector + allowlist handling + `exfiltration` synthetic PCAP | Detectors | `backend/app/detectors/exfiltration.py`, `data/benign_allowlist.yaml`, `scripts/gen_traffic.py` | `backend/tests/unit/test_detectors_p5_p6.py`, `backend/tests/e2e/test_m4_end_to_end.py` | `VERIFIED` |
| P2-3 | P6 Encrypted Malware detector + `data/ja3_blocklist.csv` (labelled EXAMPLE list) + `encrypted_malware` synthetic PCAP | Detectors | `backend/app/detectors/encrypted_malware.py`, `data/ja3_blocklist.csv`, `scripts/gen_traffic.py` | `backend/tests/unit/test_detectors_p5_p6.py`, `backend/tests/e2e/test_m4_end_to_end.py` | `VERIFIED` |
