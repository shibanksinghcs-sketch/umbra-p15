# UMBRA Build Progress Log

## Milestones 1–6 (Baseline Verified Before Continuation)
- **Done:** Scaffolding, config, structured JSON logging, `scripts/dev.py`, lazy `PcapReplaySource` (pcap + pcapng), `dpkt` `PacketParser`, directional `FlowTable`, `StreamingPipeline` with bounded queue & backpressure/drop metrics, `WindowManager` (5s tumbling / 60s sliding, event-time), feature extractors, EWMA baselines, Detectors P1–P4 (`ddos`, `scanning`, `beaconing`, `dga_dns`), `AlertAggregator`, Pydantic v2 `Alert` schema (`docs/alert_schema.json`), `scripts/gen_traffic.py`, SQLite repository, `SessionManager`, REST + WebSocket APIs, required `data_origin` on uploads, and 5-page React/TypeScript/Tailwind/Recharts frontend.
- **Verified:** 39 backend tests (`pytest`), `ruff`, `mypy`, frontend `tsc --noEmit`, Vitest (4 tests), and `vite build`.

## Phase 1: Close M6 & Benchmark (Constraint C4)
- **Done:**
  - Verified required `data_origin` (`REAL_CAPTURE` | `SYNTHETIC`) on `POST /api/sessions` uploads and frontend `AnalysisWorkspacePage.tsx`; added Vitest check.
  - Added cooperative producer yield in `StreamingPipeline` (replay mode) reducing `p95` alert latency from ~3.6s to 94–259 ms.
  - Created `bench/generate_load.py` (file-only synthetic mixed load generator in `small` 5k / `medium` 25k / `large` 75k profiles) and `bench/run_benchmark.py` (3 repeats per profile, generates `docs/benchmark.md` + `docs/benchmark.json` read by `PipelineHealthPage.tsx`).
  - Wired `python scripts/dev.py bench` and documented measured throughput target in `README.md` (`14,116.5 pps`, `39.54 Mbps`, `29.2–178.0 flows/sec`, `62.5 MB` peak RSS).
- **Verified:** `python scripts/dev.py bench`, `ruff` (49 files), `mypy`, `tsc --noEmit`, Vitest (5 passed), `vite build`, `pytest` (39 passed).

## Phase 2: Detectors P5 & P6 + JA3/JA3S/JA4
- **Done:**
  - Implemented real RFC 8701 GREASE-filtered `JA3`, `JA3S`, and `JA4` computation in `backend/app/parsing/parser.py`, plus host-pair byte accounting and TLS/QUIC metadata aggregation in `backend/app/windows/manager.py`.
  - Created `data/ja3_blocklist.csv` (labelled EXAMPLE list + offline abuse.ch SSLBL import instructions) and updated `data/benign_allowlist.yaml` with `benign_exfil_ips/ports/pairs`.
  - Implemented `ExfiltrationDetector` (`backend/app/detectors/exfiltration.py`), `EncryptedMalwareDetector` (`backend/app/detectors/encrypted_malware.py`), registered both in `backend/app/detectors/registry.py`, and added `exfiltration` + `encrypted_malware` scenarios to `scripts/gen_traffic.py`.
  - Added unit tests (`backend/tests/unit/test_detectors_p5_p6.py`), JA3 reference vector + GREASE tests in `test_parser.py`, and expanded `test_m4_end_to_end.py` to verify all 6 detectors across all 12 synthetic scenarios.
- **Verified:** `ruff` (51 source files), `mypy`, `tsc --noEmit`, `pytest` (42 passed).
- **Next:** Phase 3 (`ml/train_dga.py`, `ml/evaluate.py`, real-capture check, `docs/validation.md`, DGA ML hook behind config flag).

## Phase A: Required Deliverables
- **Done:**
  - Added printable, HTML-escaped report renderer (`backend/app/reporting/html_report.py`) and `GET /api/reports/{session_id}.html` endpoint (`backend/app/api/reports.py`).
  - Added `getHtmlReportUrl` (`frontend/src/api/client.ts`) and "Download report" button in `frontend/src/pages/AnalysisWorkspacePage.tsx`.
  - Updated `README.md` (mermaid architecture, Windows `scripts/dev.py` setup/run/test/bench/gen_traffic, verbatim `docs/benchmark.md` throughput table, alert schema, PS compliance summary, limitations).
  - Updated `docs/limitations.md` to match the 6-detector codebase and wrote 5-minute `docs/demo_script.md`.
  - Confirmed `data_origin` is required (`REAL_CAPTURE` | `SYNTHETIC`) on both upload endpoint and form; added blank-origin 422 test, HTML report integration test, and XSS escaping test in `backend/tests/integration/test_api_m5.py`.
- **Verified:** `python scripts/dev.py lint` (0 errors), `python scripts/dev.py typecheck` (mypy 53 files + `tsc --noEmit`), `npm --prefix frontend run build` (built, 738 kB chunk warning to fix in Phase B7), `python scripts/dev.py test` (43 passed).
- **Next:** Phase B (Security-operations UI upgrade).
