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

## Phase B: Security-Operations UI Upgrade
- **Done:**
  - Design system tokens centralized in `frontend/src/index.css` and `frontend/src/theme/tokens.ts` (near-black blue-grey layered surfaces, 1px hairline borders, single steel-blue accent `#3b82f6`, consistent severity colours, no neon glows/gradients/decorative animations). Bundled `@fontsource/inter` and `@fontsource/jetbrains-mono` locally (zero CDN) with `tabular-nums` and `:focus-visible` outlines.
  - App shell (`Layout.tsx` + `SessionContext.tsx`): collapsible `lucide-react` sidebar (icon rail on narrow screens), sticky top bar with session selector, `running`/`paused`/`finished` state chip, replay speed control, and always-visible `data_origin` badge (`REAL` / `SYNTHETIC` / `LIVE`).
  - Upgraded all 5 pages:
    - `LiveDashboardPage.tsx`: 4 KPI cards with real sparklines (`Sparkline.tsx`), `ThroughputChart` area chart, stacked `DetectionTimelineChart` by threat class, severity/protocol charts, top talkers with inline byte bar, `AlertFeed` with severity left-border accent and arrival highlight.
    - `AlertDetailPage.tsx`: segmented confidence gauge + breakdown, evidence table with `observed`/`indicator`/`inferred` badges and mini value-vs-threshold bars, evidence timeline, related flows, distinct always-visible **"What could not be observed"** panel, interactive investigation checklist, and analytical disclaimer.
    - `TrafficExplorerPage.tsx`: sticky sortable table, protocol chips, direction arrows, `reverse_seen` chip, human byte units, search/filter toolbar, pagination, click-IP filtering, and right-side flow details drawer.
    - `PipelineHealthPage.tsx`: static **"Passive-only guarantees"** card, 6 metric cards, latency `p50`/`p95`/`p99` bars + trend chart, and Benchmark results table reading `docs/benchmark.json`.
    - `AnalysisWorkspacePage.tsx`: restyled upload/sample workspace connected to `SessionContext`, mandatory explicit `data_origin`, and "Download report" (HTML) + JSON download buttons.
  - Quality: `Skeleton.tsx`, `Toast.tsx`, `EmptyState.tsx` with "Start a replay" CTA, route-level `React.lazy` code splitting + vendor chunks in `vite.config.ts` (eliminated `> 500 kB` chunk warning).
- **Verified:** `tsc --noEmit` (`0`), `vitest run` (`6 passed`), `vite build` (zero chunk warnings), HTTP smoke test through Vite proxy (`127.0.0.1:5173`), browser visual inspection across all 5 pages (`0` console errors; screenshots inspected including `final_step_28.png`).
- **Next:** Phase C (Code-accurate technical docs).

## Phase C: Code-Accurate Technical Docs
- **Done:** Wrote `docs/features.md`, `docs/models.md` (explicitly stating what is NOT trained), `docs/architecture.md` (mermaid diagram + module table + security boundaries), updated `docs/scoring.md` for all 6 detectors (noting heuristic thresholds chosen from synthetic data), and re-exported `docs/alert_schema.json` from Pydantic v2 `Alert.model_json_schema()`.
- **Next:** Phase D (ML trainer & validation doc).

## Phase D: ML & Validation (Conditional)
- **Done:** Added `ml/train_dga.py` (Random Forest trainer using the exact 9-element `DGA_ML_FEATURE_NAMES` vector, stratified held-out split with fixed seed, saves `ml/models/dga_rf.joblib` + generates `docs/validation.md`). Verified no public domain dataset or `REAL_CAPTURE` pcap exists in `data/`, so `ml/train_dga.py` exits with code `2` and prints exact download/placement instructions without fabricating data. Confirmed optional RF hook + lexical fallback in `backend/app/detectors/{dga_ml,registry}.py`. Wrote `docs/validation.md` cleanly separating `SYNTHETIC`, held-out ML (`NOT RUN`), and real-capture (`NOT RUN`) results.
- **Verified:** `.venv\Scripts\python.exe -m ml.train_dga` exited `2` with instructions; `ruff` clean after wrapping 3 lines.
- **Next:** Phase E (Final hardening & benchmark).

## Phase E: Final Hardening
- **Done:**
  - Re-ran `python scripts/dev.py bench` (`2026-12-23T15:13:10.765688+00:00`): `bench_large` `14,863.9` pps / `41.63` Mbps / `30.7` flows/s / `p95=141.00` ms / `66.0` MB median (`66.17` MB max) RSS / `0` drops & backpressure; `bench_small` `167.8` flows/s. Synced verbatim figures across `README.md`, `docs/demo_script.md`, `docs/models.md`, and `docs/compliance_matrix.md`.
  - Updated `docs/compliance_matrix.md` (`C1–C5`, `a–f`, `DEL-1–DEL-4`) with honest statuses (`c` remains `IMPLEMENTED_UNVERIFIED` pending public DGA training dataset).
  - Updated `.gitignore` to also exclude generated `data/samples/*.manifest.json`; verified `LICENSE` (MIT) present, `git check-ignore` covers `.venv`, `frontend/node_modules`, `frontend/dist`, `data/umbra.db`, `*.pcap`, `*.manifest.json`, and secret scan returned 0 matches.
- **Verified:** `python scripts/dev.py lint` (`0` errors), `python scripts/dev.py typecheck` (`mypy` 53 files + `tsc --noEmit`), `python scripts/dev.py test` (`43 passed, 2 warnings`), frontend `vitest run` (`6 passed`), `vite build` (clean, no chunk warnings).
- **Status:** Complete (conditional ML public-data training and real-capture validation await user-supplied datasets).
