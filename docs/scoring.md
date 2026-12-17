# UMBRA Visibility-Aware Confidence Scoring

## 1. Evidence Levels

Every evidence item in an `Alert` carries one of three evidence levels:
- `observed`: Direct measurement from captured packet headers or unencrypted metadata (e.g., `pps`, `syn_only_ratio`, `udp_reflector_packets`, `unique_dst_ports`, `dns_max_label_len`, `dns_nxdomain_rate`).
- `indicator`: Statistical or heuristic anomaly derived from observed packets (e.g., `src_ip_entropy`, `baseline_pps_zscore`, `iat_cv`, `iat_periodicity_score`, `dns_max_entropy`, `dns_mean_ngram_score`).
- `inferred`: Conclusion drawn when unidirectional capture prevents direct observation of the counterpart direction (e.g., `udp_amplification_inference`, ML classifier probability).

## 2. Confidence Formula (Differentiator D1)

For each candidate detection, the detector supplies weighted normalized signals $(w_i, s_i)$ with $w_i > 0$ and $s_i \in [0, 1]$:

$$
\text{raw\_score} = \frac{\sum_i w_i s_i}{\sum_i w_i}
$$

Each detector also declares `required_evidence`. When required return-path or counterpart evidence is absent in a one-way capture, a deterministic discount $d_k$ is applied and an explanatory note is appended to `visibility_notes`:

$$
\text{visibility\_factor} = \max\left(0.55,\; 1.0 - \sum_{k \in \text{missing}} d_k\right)
$$

$$
\text{confidence} = \text{round}\left(\text{clamp}(\text{raw\_score} \times \text{visibility\_factor} - \text{extra\_penalty},\; 0.0,\; 1.0),\; 4\right)
$$

The `confidence_breakdown` dictionary on every alert preserves `raw_score`, `visibility_factor`, `visibility_discount`, `final_confidence`, and every `signal:<name>` contribution.

## 3. Detector Weights, Visibility Discounts, and Thresholds

| Detector | Signals & Weights | Required Evidence & Discount | Thresholds & Calibration Note |
|---|---|---|---|
| **P1 DDoS** (`ddos`) | SYN flood: `syn_only_ratio` (0.40), `pps_rate` (0.30), `src_ip_entropy` / `ack_deficit` (0.20), `ewma_pps_zscore` (0.10). UDP amp: `udp_reflector_packets` (0.50), `udp_reflector_bytes` (0.50). | `reverse_ack_traffic` (`0.15` when `!reverse_seen`); `request_origin_visibility` (`0.20` for UDP reflector responses). | `min_syn_packets=80`, `min_pps=16.0`, `syn_only_ratio>=0.70`, `ack_to_syn<=0.25`, `spoof_entropy>=2.5`, `min_reflector_packets=25`, `min_reflector_bytes=10000`. Note: `min_pps=16.0` and `min_syn_packets=80` were chosen to detect moderate-rate synthetic 5s flood bursts on a laptop without requiring multi-gigabit load; production deployment thresholds should be tuned against link baselines. |
| **P2 Scanning** (`scanning`) | `port_fanout` / `host_fanout` (0.45), `low_pkt_per_target` (0.30), `syn_probe_ratio` / `udp_probe_activity` (0.25). | `reverse_rst_icmp_responses` (`0.15` when `!reverse_seen`). | `vertical_port_threshold=15`, `horizontal_host_threshold=10`, `max_packets_per_target=3.0`, `min_confidence=0.45`. |
| **P3 Beaconing** (`beaconing`) | `iat_regularity` (0.40), `periodicity_score` (0.35), `size_consistency` (0.25). | `reverse_c2_responses` (`0.15` when `!reverse_seen`); `benign_allowlist` penalty (`0.50` when matching `data/benign_allowlist.yaml`). | Evaluated on `pair_port` `sliding_60s` windows: `min_events=8`, `min_iat_mean=0.5s`, `max_iat_cv=0.35`, `max_mad_ratio=0.30`, `min_periodicity_score=0.55`, `max_pkt_size_mean=600`, `max_pkt_size_cv=0.35`, `min_confidence=0.50`. |
| **P4 DGA / DNS** (`dga_dns`) | DGA: `lexical_entropy` (0.35), `ngram_anomaly` (0.25), `digit_ratio` (0.15), `nxdomain_rate` (0.25). Tunnel: `tunnel_indicators` (0.55), `lexical_entropy` (0.20), `nxdomain_rate` (0.25). | `dns_responses` (`0.15` when `!dns_responses_seen`, substituting neutral `0.5` signal strength for NXDOMAIN). | `min_queries=5`, `mean_entropy_threshold=3.20`, `max_entropy_threshold=3.55`, `ngram_threshold=0.55`, `digit_ratio_threshold=0.25`, `nxdomain_rate_threshold=0.40`, `label_len_threshold=28`, `subdomain_depth_threshold=3`, `txt_ratio_threshold=0.30`, `reg_domain_rate_threshold=8`, `min_confidence=0.45`. Require `>=2` DGA indicators OR `>=2` tunnel indicators (or ML probability `>=0.70` when M7 Random Forest is enabled). |

## 4. Threshold Honesty Statement

Initial thresholds above are heuristic defaults sized for laptop-scale synthetic scenarios and 5s/60s windows rather than calibrated on external ISP/enterprise datasets (such as CTU-13, MAWI, or CIC-IDS2017). External validation and ML model metrics will be generated in Milestone 7 (`docs/validation.md`).
