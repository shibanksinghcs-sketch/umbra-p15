# UMBRA Visibility-Aware Confidence Scoring

## 1. Evidence Levels

Every evidence item in an `Alert` carries one of three evidence levels:
- `observed`: Direct measurement from captured packet headers or unencrypted metadata (e.g., `pps`, `syn_only_ratio`, `udp_reflector_packets`, `unique_dst_ports`, `outbound_bytes`, `ja3_blocklist_match`, `tls_ja4`, `tls_ja3s`).
- `indicator`: Statistical or heuristic anomaly derived from observed packets (e.g., `src_ip_entropy`, `baseline_pps_zscore`, `baseline_ratio_zscore`, `iat_cv`, `iat_periodicity_score`, `dns_max_entropy`, `dns_mean_ngram_score`, `tls_pkt_size_cv`, `tls_iat_cv`).
- `inferred`: Conclusion drawn when unidirectional capture prevents direct observation of the counterpart direction (e.g., `udp_amplification_inference`, ML classifier probability).

## 2. Confidence Formula (Differentiator D1)

For each candidate detection, the detector supplies weighted normalized signals $(w_i, s_i)$ with $w_i > 0$ and $s_i \in [0, 1]$ (`backend/app/alerts/scoring.py`):

$$
\text{raw\_score} = \frac{\sum_i w_i s_i}{\sum_i w_i}
$$

Each detector declares `required_evidence`. When required return-path or counterpart evidence is absent in a one-way capture, a deterministic discount $d_k$ is applied and an explanatory note is appended to `visibility_notes` (displayed in the UI's **"What could not be observed"** panel):

$$
\text{visibility\_factor} = \max\left(0.55,\; 1.0 - \sum_{k \in \text{missing}} d_k\right)
$$

$$
\text{confidence} = \text{round}\left(\text{clamp}(\text{raw\_score} \times \text{visibility\_factor} - \text{extra\_penalty},\; 0.0,\; 1.0),\; 4\right)
$$

Every emitted alert stores `confidence_breakdown` containing `raw_score`, `visibility_factor`, `visibility_discount`, `final_confidence`, and each `signal:<name>` contribution.

## 3. Detector Weights, Visibility Discounts & Thresholds (All 6 Detectors)

| Detector | Signals & Weights | Required Evidence & Discounts | Default Thresholds |
|---|---|---|---|
| **P1 DDoS** (`ddos`) | SYN flood: `syn_only_ratio` (`0.40`), `pps_rate` (`0.30`), `src_ip_entropy` or `ack_deficit` (`0.20`), `ewma_pps_zscore` (`0.10`). UDP amp: `udp_reflector_packets` (`0.50`), `udp_reflector_bytes` (`0.50`). | `reverse_ack_traffic` (`0.15` when `!reverse_seen`); `request_origin_visibility` (`0.20` for UDP reflector responses). | `min_syn_packets=80`, `min_pps=16.0`, `syn_only_ratio_threshold=0.70`, `ack_to_syn_max=0.25`, `spoof_entropy_threshold=2.5`, `min_reflector_packets=25`, `min_reflector_bytes=10000`, `ewma_z_threshold=3.0`, `min_confidence=0.45`. |
| **P2 Scanning** (`scanning`) | `port_fanout` / `host_fanout` (`0.45`), `low_pkt_per_target` (`0.30`), `syn_probe_ratio` / `udp_probe_activity` (`0.25`). | `reverse_rst_icmp_responses` (`0.15` when `!reverse_seen`). | `vertical_port_threshold=15`, `horizontal_host_threshold=10`, `max_packets_per_target=3.0`, `min_confidence=0.45`. |
| **P3 Beaconing** (`beaconing`) | `iat_regularity` (`0.40`), `periodicity_score` (`0.35`), `size_consistency` (`0.25`). | `reverse_c2_responses` (`0.15` when `!reverse_seen`); benign allowlist extra penalty (`0.50` when matching `data/benign_allowlist.yaml`). | `pair_port` `sliding_60s`: `min_events=8`, `min_iat_mean=0.5`, `max_iat_cv=0.35`, `max_mad_ratio=0.30`, `min_periodicity_score=0.55`, `max_pkt_size_mean=600.0`, `max_pkt_size_cv=0.35`, `min_confidence=0.50`. |
| **P4 DGA / DNS** (`dga_dns`) | DGA: `lexical_entropy` (`0.35`), `ngram_anomaly` (`0.25`), `digit_ratio` (`0.15`), `nxdomain_rate` (`0.25`). Tunnel: `tunnel_indicators` (`0.55`), `lexical_entropy` (`0.20`), `nxdomain_rate` (`0.25`). | `dns_responses` (`0.15` when `!dns_responses_seen`; neutral `0.5` NXDOMAIN signal strength substituted). | `src` `tumbling_5s`: `min_queries=5`, `mean_entropy_threshold=3.20`, `max_entropy_threshold=3.55`, `ngram_threshold=0.55`, `digit_ratio_threshold=0.25`, `nxdomain_rate_threshold=0.40`, `label_len_threshold=28`, `subdomain_depth_threshold=3`, `txt_ratio_threshold=0.30`, `reg_domain_rate_threshold=8`, `min_confidence=0.45`. Requires `>=2` DGA hits or `>=2` tunnel hits (or optional ML probability `>=0.70`). |
| **P5 Exfiltration** (`exfiltration`) | `outbound_volume` (`0.40`), `byte_ratio` (`0.30`), `sustained_duration` (`0.20`), `ewma_baseline_zscore` (`0.10`). | `inbound_return_traffic` (`0.20` when `!reverse_seen` or `inbound_bytes == 0`); `ewma_host_baseline` (`0.05` while warming up); allowlist extra penalty (`0.60` when matching `benign_exfil_ips/ports/pairs`). | `pair_port` `sliding_60s`: `min_outbound_bytes=120000`, `min_packets=60`, `min_duration_sec=4.0`, `min_byte_ratio=8.0`, `ratio_z_threshold=3.0`, `bps_z_threshold=3.0`, `min_confidence=0.45`. |
| **P6 Encrypted Malware** (`encrypted_malware`) | JA3 match: `ja3_blocklist` (`0.65`) + (`sequence_timing_size` `0.35` or `tls_handshake_metadata` `0.35`). Sequence-only: `sequence_timing_size` (`0.35`). | `tls_server_hello` (`0.15` when no ServerHello or `!reverse_seen`); `quic_crypto_limits` (`0.20` when QUIC observed without TLS ClientHello). Always includes a no-decryption visibility note. | `pair_port` `sliding_60s`: `min_sequence_packets=8`, `uniform_size_cv_max=0.12`, `uniform_iat_cv_max=0.25`, `min_confidence=0.45`. |

## 4. Threshold Calibration Honesty Statement

**All thresholds listed above were chosen from heuristic defaults and laptop-scale synthetic traffic scenarios** (`scripts/gen_traffic.py`, 5s tumbling and 60s sliding windows) — **not** calibrated against production ISP or enterprise traffic corpora. Operational deployments must recalibrate thresholds and allowlists against local baselines. Confidence scores indicate *suspicious indicators* consistent with a threat pattern and never prove or confirm an attack.
