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
- **Next:** Phase 2 (Detectors P5 Exfiltration & P6 Encrypted Malware + real JA3/JA3S/JA4 computation).
