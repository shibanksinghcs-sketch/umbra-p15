# UMBRA Known Limitations

This document tracks technical, operational, and test-coverage limitations of the UMBRA prototype. It will be expanded as milestones progress.

## Architectural & Passive-Only Constraints

- **Unidirectional visibility:** In a data-diode or one-way mirror deployment, return-path packets (TCP SYN-ACK/ACKs, DNS responses, inbound/outbound byte symmetry) may be absent. Detectors explicitly lower confidence and emit `visibility_notes` when required reverse evidence is missing rather than treating absence of responses as proof of attack.
- **No active verification:** UMBRA never sends probes, performs active DNS or reverse-DNS lookups, completes handshakes, or injects inline blocks.
- **No payload decryption:** TLS and QUIC traffic are analyzed solely from unencrypted handshake/packet metadata (e.g., SNI, cipher suites, extensions, packet sizes, inter-arrival timing). QUIC metadata support is best-effort for long headers only.

## Capture & Format Limits

- **IP fragmentation:** IPv4 and IPv6 fragments are counted (`fragmented`, `skipped`) and skipped rather than reassembled, keeping memory strictly bounded.
- **Mixed-link-type PCAPNG (UNTESTED):** `_iter_pcapng_records` parses multiple Interface Description Blocks (`IDB`s) and tracks per-interface `(linktype, ts_divisor, ts_offset)`, but mixed-link-type multi-IDB PCAPNG files have **not yet been tested** against real or synthetic captures.

## Detection & ML Scope (Updated through Milestone 4)

- **Detectors P5 (Exfiltration) and P6 (Encrypted Malware):** Scheduled for Milestone 7; not yet implemented.
- **DGA Random Forest classifier:** Rule- and lexical-feature scoring is implemented in Milestone 4; the trained Random Forest classifier (`ml/train_dga.py`) and generated validation metrics (`docs/validation.md`) are scheduled for Milestone 7.
- **Threshold calibration:** Initial detector thresholds are heuristic defaults documented in `docs/scoring.md` and have not yet been evaluated against external public PCAP corpora (e.g., CTU-13, MAWI, CIC-IDS2017).
