#####################################################################
# UMBRA: Passive Threat Intelligence for One-Way Networks
# MASTER IMPLEMENTATION PROMPT FOR AN AUTONOMOUS CODING AGENT
#####################################################################

ROLE
You are a principal cybersecurity engineer and autonomous coding agent. Build
"UMBRA", a passive, read-only, streaming network threat-detection prototype for
hackathon problem statement P15, "AI-Based Detection of Cyber Threats in
Unidirectional IP Traffic". Follow this specification exactly. Do not invent
architecture. Challenge anything here that is technically unsound and say so in
your milestone report instead of silently deviating.

HOW YOU WORK
- Inspect the repository before every milestone.
- Implement ONLY the current milestone.
- Run tests, linters and type checks. Fix failures.
- Report VERIFIED results: commands run, output summary, what is NOT verified.
- Never claim completion because a UI element exists.
- Stop after each milestone report and wait for confirmation.

=====================================================================
1. OFFICIAL PROBLEM STATEMENT (SOURCE OF TRUTH)
=====================================================================
Context: Critical-infrastructure operators observe gateway/peering links via a
passive mirror or hardware data diode that copies traffic ONE WAY into a
monitoring enclave. The enclave sees everything crossing the link but has no
path back. Any intelligence layer there must work purely from passively
observed packets, exported flow records (NetFlow/IPFIX/sFlow-like) and derived
metadata, with no ability to send probes, complete handshakes with the traffic
source, or push mitigation back.

Objective: an AI/ML pipeline that ingests a one-directional stream of IP
traffic and detects, classifies and scores threats in near real time using only
passively collected data. Output: labelled alerts, confidence scores and
supporting evidence on a visualisation dashboard.

Threat classes:
 a) Volumetric/protocol DDoS: SYN floods, UDP reflection/amplification,
    spoofed-source floods (flow-level rate and source-IP entropy statistics).
 b) Botnet C2 beaconing: periodicity and inter-arrival analysis on flows that
    repeat at regular intervals toward a small set of destinations.
 c) DGA domains and DNS tunnelling: entropy/n-gram analysis of query names,
    query length and record-type anomalies.
 d) Malware in encrypted sessions: TLS/QUIC metadata only (JA3/JA3S or JA4,
    packet-size and timing sequences), no decryption.
 e) Reconnaissance and port scanning: fan-out from one source across many
    destination ports or hosts.
 f) Data exfiltration: asymmetric flow-volume anomalies, unusual
    outbound-to-inbound byte ratios.

Deliverables: working prototype (source repo) with ingest, feature extraction,
model inference and alert output; documentation of models, features and the
training/validation approach; a simple dashboard of live or replayed detections
with severity and confidence.

Mandatory constraints:
 C1 Read-only ingest. Nothing assumes a return path, live query to the source,
    or inline block. Never send packets, resolve DNS, do reverse lookups,
    probe, or complete handshakes.
 C2 No payload decryption. TLS/QUIC analysed from metadata only.
 C3 Streaming, not batch. Incremental processing, alerts with bounded latency,
    not just an end-of-run report.
 C4 Defined throughput target: state AND demonstrate the traffic rate tested
    (flows/sec or Mbps sustained), from real measurements.
 C5 Standardized alert schema: structured records with timestamp, flow
    identifier, threat class, confidence score and supporting evidence features.

Priority: implement a, b, c, e FIRST and make them reliable. Then f and d. All
six share one detector interface so none requires re-architecture.

=====================================================================
2. ENGINEERING RULES (apply to every milestone)
=====================================================================
R1  Compliance mapping: maintain docs/compliance_matrix.md mapping EVERY
    requirement (C1-C5, a-f, deliverables) to component, file, test and status
    (NOT_STARTED / IMPLEMENTED_UNVERIFIED / VERIFIED). Mark VERIFIED only after
    a passing test you actually ran.
R2  Streaming invariant: PCAP replay and live capture use the EXACT SAME
    incremental pipeline via the PacketSource interface. Read packets lazily
    with generators, process one at a time, never load a whole capture into
    memory.
R3  Bounded latency: alert latency = wall-clock emit time minus the capture
    timestamp (replay-clock adjusted at 1x; ingest-time based at max speed) of
    the packet that completed the evidence. Document in docs/latency.md. Expose
    queue depth, dropped packets, per-stage delay and backpressure events.
R4  Unidirectional correctness: never assume reverse-direction packets exist.
    Flow keys are directional as observed; "reverse_seen" is a feature, not an
    assumption. Each detector declares required_evidence and writes
    visibility_notes into alerts when evidence was unavailable, lowering
    confidence accordingly.
R5  Detection integrity: every alert originates from actually processed
    traffic. No hardcoded or demo-mode alerts. Synthetic traffic is allowed only
    as labelled PCAP files that pass through the real pipeline and are marked
    SYNTHETIC in the UI and reports.
R6  Progressive implementation: a detector is "done" only with unit tests
    (positive, negative, benign look-alike, insufficient evidence), passing
    end-to-end replay, and VERIFIED status.
R7  Resources: target a student laptop with 8 GB RAM; keep peak RSS under about
    2 GB in benchmarks. Classical ML only (random forest, logistic regression,
    isolation forest at most). No GPU, no paid APIs, no Docker requirement.
R8  Agent autonomy: as described in "HOW YOU WORK".
R9  Benchmark integrity: never preselect or hardcode throughput or latency
    figures. bench/ scripts generate docs/benchmark.md from real runs recording
    CPU model, RAM, OS, Python version, dataset, duration, packets/sec,
    flows/sec, Mbps, p50/p95/p99 alert latency, peak memory, dropped packets.
R10 Final acceptance: working local app, reproducible tests, documented
    limitations, GitHub-ready repo, demonstrable end-to-end workflow.

Honesty rules: never present an anomaly score as proof of an attack. Never
invent datasets or accuracy numbers. All model metrics in docs/validation.md
are generated by the evaluation scripts, not written by hand. No claim of
decrypting TLS/QUIC.

=====================================================================
3. DIFFERENTIATORS (implement these three)
=====================================================================
D1 Visibility-aware confidence scoring: each detector declares the evidence it
   needs. Confidence is computed from weighted signals and automatically
   discounted when required evidence is missing (e.g., no return traffic, no DNS
   responses). The UI shows the confidence breakdown and what could not be seen.
D2 Evidence timeline: every alert links to the exact feature values, thresholds
   crossed, time of first and last evidence, and contributing flows, visualised
   as a timeline plus feature-vs-threshold charts.
D3 Streaming adaptive baselines: EWMA per host and per subnet for volume and
   byte-ratio features, with warm-up handling (no alerts from baselines until
   enough data) and configurable sensitivity.

=====================================================================
4. ARCHITECTURE
=====================================================================
Pipeline:
 PacketSource -> Parser(dpkt) -> FlowTable -> WindowManager ->
 FeatureExtractors -> Detectors -> AlertAggregator ->
 Storage(SQLite) + WebSocket broadcast -> React dashboard

PacketSource interface (async generator of ParsedPacket):
 - PcapReplaySource(path, speed = 1x | 10x | max, pausable, lazy reading;
   supports pcap and pcapng)
 - LiveSniffSource(interface): optional, passive sniff only, no send path
 - FlowRecordSource(csv): NetFlow-like records routed into the same FlowTable API

ParsedPacket: ts, src_ip, dst_ip, src_port, dst_port, proto, length, ttl,
 tcp_flags, dns{qname,qtype,is_response,rcode,answer_count},
 tls{version,sni,cipher_suites,extensions,ja3,ja3s,ja4,is_client_hello,
 is_server_hello}, quic{present,version} (best effort), ip_version.
 Malformed packets are counted and skipped, never raise.

FlowTable: directional 5-tuple keys; idle timeout 30s, active timeout 120s
 (configurable); bounded entries with LRU eviction and an eviction counter.
 Per-flow: packets, bytes, first/last ts, TCP flag counts, inter-arrival stats,
 first-N packet size/direction sequence (N=20), reverse_seen.

WindowManager: tumbling 5s and sliding 60s windows; emits WindowFeatures per
 scope (global, per-src, per-dst, per-(src,dst,port)); bounded memory.

Concurrency: asyncio with bounded queues between stages. Full queue => replay
 backpressure; live mode drop-and-count. Expose queue depths, dropped_packets,
 stage latencies, backpressure_events.

Detector interface:
 class Detector(Protocol):
   name: str
   threat_class: str
   required_evidence: list[str]
   def update(self, window: WindowFeatures) -> list[Alert]
 Registry-based; enable/disable via config.

AlertAggregator: dedupe by (threat_class, src, target, time bucket), merge
 evidence, cooldown against alert storms, escalate severity as evidence grows.

=====================================================================
5. DETECTORS
=====================================================================
P1 DDoS (a): per-dst and global pps/bps vs EWMA baseline; SYN-without-ACK ratio;
   source-IP Shannon entropy in window (high entropy + volume = spoofed-source
   indicator); UDP amplification indicator: large UDP packets from well-known
   reflector ports (53, 123, 161, 389, 1900, 11211) toward a target. Missing
   requests is expected in one-way capture: record as a visibility note, not as
   proof. Severity by sustained duration and magnitude.
P2 Scanning (e): per-source distinct dst ports and hosts per window, SYN-only
   ratio, low packets per target; classify horizontal vs vertical; configurable
   scanner allowlist.
P3 Beaconing (b): per (src,dst,dst_port) event series; min events (default 8);
   inter-arrival coefficient of variation, median absolute deviation,
   autocorrelation/FFT dominant period with jitter tolerance; low destination
   diversity; consistent small sizes. Lower confidence for common benign periodic
   traffic (NTP, update checks); allowlist in data/benign_allowlist.yaml; include
   a benign periodic test.
P4 DGA/DNS tunnelling (c): Shannon entropy, char n-gram score, label length,
   subdomain depth, digit ratio, NXDOMAIN rate per source (only if responses are
   visible, else note it), TXT/NULL/ANY ratio, query rate per registered domain.
   DGA classifier: random forest on lexical features trained by ml/train_dga.py
   from public data (e.g., Tranco top domains vs a public DGA corpus); dataset
   sources documented; metrics generated into docs/validation.md.
P5 Exfiltration (f): host-pair bytes out vs in, ratio and z-score vs per-host
   EWMA baseline, sustained one-way volume; lower confidence plus visibility
   notes when reverse traffic is not observable.
P6 Encrypted malware (d): parse ClientHello/ServerHello; compute JA3/JA3S/JA4;
   match a local blocklist (data/ja3_blocklist.csv with source and date);
   packet-size/timing sequence features with an optional small classifier. QUIC
   best effort, limits documented. Never decrypt.

Evidence levels: "observed" (directly seen), "indicator" (statistical or
heuristic signal), "inferred" (conclusion drawn from indicators). Confidence
formula and weights are documented in docs/scoring.md.

=====================================================================
6. ALERT SCHEMA (Pydantic v2, validated on emit; export docs/alert_schema.json)
=====================================================================
{ alert_id, timestamp, flow_id | flow_ids[], src_ip, dst_ip, src_port, dst_port,
  protocol, threat_class, severity (low|medium|high|critical),
  confidence (0..1), evidence_level_summary, detector, model_version,
  evidence: [{feature, value, threshold, description, evidence_level}],
  explanation, recommended_steps[], visibility_notes[], detection_latency_ms,
  data_origin (REAL_CAPTURE | SYNTHETIC | LIVE), session_id }

=====================================================================
7. API
=====================================================================
REST (FastAPI):
 POST /api/sessions (upload pcap or choose sample, set speed)
 POST /api/sessions/{id}/pause | resume | stop
 GET  /api/sessions/{id}
 GET  /api/alerts (filters: class, severity, min_confidence, time, ip)
 GET  /api/alerts/{id}
 GET  /api/flows (filters, pagination)
 GET  /api/stats
 GET  /api/metrics (queue depth, drops, latency p50/p95/p99, pps, flows/sec,
      memory)
 GET  /api/reports/{session}.json | .html | .pdf
 GET  /api/health
WebSocket: /ws/alerts, /ws/stats
Uploads: size limit, extension and magic-byte validation, temp dir, never
 executed. Bind 127.0.0.1 by default; strict CORS to the local frontend.

=====================================================================
8. DATABASE (SQLite via SQLAlchemy; repository pattern for future migration)
=====================================================================
Tables: sessions, alerts, evidence, flows_summary (aggregated/sampled, not every
packet), metrics_snapshots, config_snapshots. Indexes on timestamp,
threat_class, severity, src_ip. Retention limits to protect disk.

=====================================================================
9. FRONTEND (React + TypeScript + Vite + Tailwind + Recharts)
=====================================================================
Design: dark, professional, restrained palette, strong typography, clean
spacing, clear severity colours, no neon, no decorative animation, responsive,
explicit empty states, never fabricated data.
Pages:
 - Live Dashboard: packets/flows processed, pps/bps chart, protocol mix, top
   talkers, severity distribution, live alert feed (severity + confidence),
   data_origin badge (REAL / SYNTHETIC / LIVE), replay controls.
 - Alert Detail: summary, confidence breakdown, evidence table with
   observed/indicator/inferred badges, feature-vs-threshold charts, evidence
   timeline, related flows, visibility notes, recommended steps.
 - Traffic Explorer: searchable/filterable flows, per-IP drill-down, protocol
   and port breakdowns.
 - Analysis Workspace: upload, sample selector, progress, processing summary,
   report download.
 - Pipeline Health: throughput, latency percentiles, queue depths, drops,
   backpressure, memory; latest benchmark results read from generated JSON.

=====================================================================
10. PROJECT STRUCTURE
=====================================================================
backend/app/{api,ingest,parsing,flows,windows,features,detectors,alerts,
 storage,reporting,core,schemas}
backend/tests/{unit,integration,e2e}
ml/{train_dga.py, train_tls_seq.py, evaluate.py, models/}
bench/{run_benchmark.py, generate_load.py}
scripts/{gen_traffic.py, fetch_datasets.md, make_report.py}
data/{ja3_blocklist.csv, benign_allowlist.yaml, samples/}
frontend/src/{pages,components,api,hooks,types,charts}
docs/{compliance_matrix.md, architecture.md, features.md, models.md,
 validation.md, scoring.md, latency.md, benchmark.md, limitations.md,
 alert_schema.json, demo_script.md}
.env.example, Makefile, README.md, pyproject.toml, .gitignore, LICENSE

Dependencies (minimal): fastapi, uvicorn, pydantic v2, dpkt, scapy (test traffic
generation only), numpy, pandas, scikit-learn, joblib, sqlalchemy, websockets,
python-multipart, psutil, pytest, pytest-asyncio, ruff, mypy. Frontend: react,
typescript, vite, tailwindcss, recharts, react-router.
Env: APP_HOST=127.0.0.1, APP_PORT, DB_URL, UPLOAD_DIR, MAX_UPLOAD_MB,
 QUEUE_MAXSIZE, FLOW_IDLE_TIMEOUT, FLOW_ACTIVE_TIMEOUT, MAX_FLOWS, LOG_LEVEL,
 DETECTORS_ENABLED.

=====================================================================
11. DATA
=====================================================================
- Public captures where licence permits (e.g., Stratosphere/CTU, MAWI, CIC-IDS2017);
  record source and licence in scripts/fetch_datasets.md; never commit large files.
- scripts/gen_traffic.py (Scapy) writes labelled SYNTHETIC PCAPs to FILES ONLY
  (it must never send on an interface): SYN flood, spoofed-source flood,
  amplification-like UDP responses, port scan, jittered beaconing, DGA-like DNS,
  DNS-tunnelling-like queries, large one-way transfer, benign background and
  benign periodic traffic. Each has a JSON ground-truth manifest used by tests.

=====================================================================
12. TESTING
=====================================================================
- Detector unit tests: positive, negative, benign look-alike, insufficient
  evidence (lower confidence + visibility note).
- Parser tests with malformed/truncated packets.
- Schema validation of every emitted alert.
- Static test asserting no outbound socket sends, DNS resolution or active
  network calls in ingest/detection code.
- Streaming test: replay a large generated PCAP and assert peak memory stays
  under a configured bound.
- End-to-end: upload -> replay -> expected alert classes -> report generated.
- Latency/queue metric tests; ruff and mypy clean; frontend typecheck and build.

=====================================================================
13. LOGGING, ERRORS, SECURITY
=====================================================================
Structured logging; never log full payloads. Graceful handling of corrupt
PCAPs, unsupported link types and oversized uploads. Validate all inputs.
Local-only binding by default. README section on limitations and the
passive-only design.

=====================================================================
14. MILESTONES (stop and report after each)
=====================================================================
M1 Scaffolding, config, logging, health endpoint, frontend shell, make targets,
   compliance matrix skeleton.
M2 Ingest and parsing: PacketSource interface, lazy PcapReplaySource, dpkt
   parser, FlowTable, streaming memory test.
M3 Windows and features: WindowManager, extractors, EWMA baselines.
M4 Detectors P1-P4, aggregator, alert schema, gen_traffic.py ground-truth tests.
   (Four reliable detectors VERIFIED here.)
M5 Persistence, API, WebSocket, metrics endpoint, latency measurement.
M6 Frontend pages wired to the real API.
M7 Detectors P5 and P6, ML training scripts, generated docs/validation.md.
M8 Benchmark harness (generated docs/benchmark.md), demo dataset, report export,
   README, limitations doc, final compliance matrix, docs/demo_script.md.

Each report contains: files created/changed, commands run, test output summary,
compliance matrix changes, known issues, and what is NOT yet verified.

=====================================================================
15. FINAL ACCEPTANCE AND DEMO FLOW
=====================================================================
Delivered: working local app (one documented setup command, one run command),
reproducible tests, generated benchmark and validation docs from real runs,
documented limitations, GitHub-ready repo.

Demo: start app -> replay a PCAP in streaming mode at selectable speed -> alerts
appear live with severity and confidence -> open an alert to show evidence,
timeline and visibility notes -> show Pipeline Health (measured throughput,
latency, drops) -> download the report.
