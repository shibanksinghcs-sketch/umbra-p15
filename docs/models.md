# UMBRA Detection Models & Honest ML Status

This document states exactly which approach each detector uses — **rule-based**, **statistical**, or **machine learning** — and explicitly states what is **NOT** trained or shipped in this repository.

## 1. Per-Detector Approach Matrix

| Detector | Threat Class | Version | Approach | Trained ML Model Included? | Notes |
|---|---|---|---|---|---|
| **P1 `ddos`** | `ddos` (a) | `0.1.0-rules` | Rule + Statistical (EWMA baseline z-score, Shannon source-IP entropy) | **No** | Evaluates `dst` `tumbling_5s` windows for SYN floods, spoofed-source floods, and UDP amplification reflector ports. |
| **P2 `scanning`** | `scanning` (e) | `0.1.0-rules` | Rule + Heuristic (distinct dst ports/hosts fan-out, packets-per-target ratio, allowlist) | **No** | Evaluates `src` windows for horizontal and vertical scan indicators. |
| **P3 `beaconing`** | `beaconing` (b) | `0.1.0-rules` | Statistical (IAT CV, MAD ratio, FFT spectral periodicity score, packet-size CV) + Allowlist | **No** | Evaluates `pair_port` `sliding_60s` windows; downgrades allowlisted benign periodic traffic (`data/benign_allowlist.yaml`). |
| **P4 `dga_dns`** | `dga_dns` (c) | `0.1.0-lexical` (fallback) / `0.2.0-rf+lexical` (when RF enabled & model exists) | Lexical Statistical Rules (entropy, bigram anomaly, digit ratio, NXDOMAIN, label length, subdomain depth, TXT/NULL/ANY ratio) + **Optional Random Forest Hook** | **No** (no model artifact committed; disabled by default `DGA_ML_ENABLED=false`) | Loads `ml/models/dga_rf.joblib` via `backend/app/detectors/dga_ml.py` if enabled and present; cleanly falls back to lexical rules otherwise. |
| **P5 `exfiltration`** | `exfiltration` (f) | `0.1.0-rules` | Rule + Statistical (host-pair outbound/inbound byte ratio, EWMA z-score) + Allowlist | **No** | Evaluates `pair_port` `sliding_60s` windows; applies unidirectional visibility discount when inbound traffic is absent. |
| **P6 `encrypted_malware`** | `encrypted_malware` (d) | `0.1.0-metadata` | Blocklist Matching (JA3) + Statistical Sequence Heuristic (packet-size CV & IAT CV) | **No** | Metadata-only (no payload decryption). Ships with a small labelled `EXAMPLE` `data/ja3_blocklist.csv` for offline verification — **not** a live threat feed. |

## 2. What Is NOT Trained

- **No production-trained Random Forest DGA model is bundled.** Because large public domain lists (Tranco top domains and public DGA corpora) are not committed to Git, `ml/models/` contains only `.gitkeep`. To train locally, supply the dataset files described in `ml/train_dga.py` and `docs/validation.md`.
- **No TLS/QUIC sequence ML classifier is trained or enabled.** `P6 encrypted_malware` uses deterministic JA3 blocklist matching plus statistical packet-size/IAT CV thresholds.
- **No deep learning, LLM, or GPU-dependent models are used** (by design, per Rule R7 for 8 GB laptop CPU execution).
- **No external threat-intel feeds are fetched at runtime** (strictly passive/offline per Constraint C1).

## 3. Why Classical Statistical Rules First?

In a unidirectional monitoring enclave where ground-truth labelled captures are scarce and analysts cannot verify threats via active probing:
1. Every alert must expose concrete, auditable feature values, thresholds, and evidence levels (`observed` / `indicator` / `inferred`).
2. Missing return-path signals (e.g., no `SYN-ACK`/`ACK`, no DNS responses, no inbound bytes) can be discounted explicitly via `visibility_notes` rather than hidden inside an opaque neural score.
3. Bounded CPU/RAM overhead keeps peak RSS well under 2 GB (measured at `66.17 MB` max across benchmark runs in `docs/benchmark.md`).

## 4. Analytical Honesty Statement

Detector thresholds are heuristic defaults sized for laptop-scale streaming windows and synthetic scenarios. Passing synthetic test scenarios confirms pipeline and detector correctness — it does **not** prove detection accuracy, precision, or recall on real-world enterprise or ISP traffic.
