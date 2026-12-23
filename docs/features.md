# UMBRA Feature Reference

All features are computed incrementally from passively observed packet headers, directional flows (`FlowTable`), and event-time windows (`WindowManager`: `tumbling_5s` and `sliding_60s`). No payloads are decrypted and no outbound lookups occur.

Source modules:
- `backend/app/features/extractors.py`
- `backend/app/features/ewma.py`
- `backend/app/windows/manager.py`
- `backend/app/schemas/window.py`
- `backend/app/parsing/parser.py`

## 1. Volume, Protocol & Rate Features

| Feature (`WindowFeatures`) | How Computed | Consumed By |
|---|---|---|
| `packet_count`, `byte_count` | Running counts of parsed packets and total wire bytes within the window. | All detectors (`ddos`, `scanning`, `beaconing`, `dga_dns`, `exfiltration`, `encrypted_malware`) |
| `pps`, `bps` | `packet_count / duration_sec` and `(byte_count * 8) / duration_sec` over the window span. | `ddos` (rate check & signal), `exfiltration` (baseline context) |
| `tcp_packets`, `udp_packets`, `other_packets` | Protocol counters from parsed IP transport headers. | `ddos`, `exfiltration`, `encrypted_malware` |
| `outbound_bytes`, `inbound_bytes`, `outbound_inbound_ratio` | Host-pair directional bytes tracked in `pair_port` `sliding_60s` windows; ratio is `outbound_bytes / inbound_bytes` when `inbound_bytes > 0`, else `None`. | `exfiltration` |
| `transfer_duration_sec` (`last_ts - first_ts`) | Event-time span between first and last observed packet in the window. | `exfiltration` |

## 2. TCP Flag & Unidirectional Visibility Features

| Feature | How Computed | Consumed By |
|---|---|---|
| `syn_count`, `ack_count`, `fin_count`, `rst_count`, `syn_only_count` | Bitmask counts from TCP header flags (`TH_SYN`, `TH_ACK`, `TH_FIN`, `TH_RST`). `syn_only_count` counts packets with `SYN` set and `ACK` clear. | `ddos`, `scanning` |
| `syn_only_ratio` | `syn_only_count / tcp_packets` when `tcp_packets > 0`. | `ddos`, `scanning` |
| `ack_to_syn_ratio` | `ack_count / syn_count` when `syn_count > 0`, else `None`. | `ddos` |
| `reverse_seen` | Boolean set when packets in the opposite directional 5-tuple have been observed in `FlowTable` / window. | All detectors (drives visibility discounts & `visibility_notes`) |
| `dns_responses_seen` | Boolean indicating whether any DNS response packet (`qr=1`) was seen for the source host in the window. | `dga_dns` (controls NXDOMAIN observability & discount) |

## 3. Diversity, Entropy & Amplification Features

| Feature | How Computed | Consumed By |
|---|---|---|
| `src_ip_entropy` | Shannon entropy $H = -\sum p_i \log_2 p_i$ over observed source IP counts in `dst` windows (`shannon_entropy_counts`). | `ddos` (spoofed-source indicator) |
| `unique_src_ips`, `unique_dst_ips`, `unique_dst_ports`, `unique_targets` | Cardinality of distinct IPs/ports observed in the window. | `ddos` (`unique_src_ips`), `scanning` (`unique_dst_ports`, `unique_dst_ips`) |
| `packets_per_target` | `packet_count / max(unique_targets, 1)`. | `scanning` |
| `udp_reflector_packets`, `udp_reflector_bytes`, `udp_reflector_ports` | Count and byte sum of UDP packets whose source port is in `UDP_REFLECTOR_PORTS = {53, 123, 161, 389, 1900, 11211}`. | `ddos` (UDP amplification indicator) |

## 4. Inter-Arrival Timing, Periodicity & Packet-Size Features

| Feature | How Computed | Consumed By |
|---|---|---|
| `iat_count`, `iat_mean`, `iat_stddev`, `iat_cv`, `iat_mad` | Sorted event-time differences `np.diff(ts_sorted)` (`iat >= 0`): sample mean, sample stddev (`ddof=1`), coefficient of variation `std / mean`, and median absolute deviation `median(|iat - median|)`. | `beaconing`, `encrypted_malware` (`iat_mean`, `iat_cv`) |
| `iat_dominant_period`, `iat_periodicity_score` | Bins arrival counts at `bin_w ≈ median_iat / 4` (clamped `[0.05, 1.0]` s, capped at 2,048 bins), runs `np.fft.rfft` with DC removed, finds peak power frequency (`1 / peak_freq`), and combines `0.5 * (peak_power / total_power) + 0.5 * (1 / (1 + cv))`. | `beaconing` |
| `pkt_size_mean`, `pkt_size_stddev`, `pkt_size_cv` | Mean, sample stddev (`ddof=1`), and CV (`std / mean`) of packet lengths. | `beaconing`, `encrypted_malware` |

## 5. DNS Lexical & Query-Rate Features

Computed strictly from passively parsed DNS query names and response headers (`backend/app/features/extractors.py`):

| Feature | How Computed | Consumed By |
|---|---|---|
| `dns_query_count`, `dns_response_count` | Counts of DNS queries and responses in `src` `tumbling_5s` windows. | `dga_dns` |
| `dns_nxdomain_count`, `dns_nxdomain_rate` | Count and fraction of DNS responses with `rcode == NXDOMAIN` (only non-`None` when `dns_responses_seen`). | `dga_dns` |
| `dns_txt_null_any_count`, `dns_txt_null_any_ratio` | Count/ratio of queries with record type `TXT`, `NULL`, or `ANY`. | `dga_dns` (tunnelling) |
| `dns_max_entropy`, `dns_mean_entropy` | Character-level Shannon entropy of the longest non-TLD label. | `dga_dns` |
| `dns_max_label_len`, `dns_max_qname_len`, `dns_max_subdomain_depth` | Label length, full query length, and `max(0, len(labels) - 2)`. | `dga_dns` (tunnelling) |
| `dns_max_digit_ratio` | Fraction of digits in joined non-TLD labels. | `dga_dns` |
| `dns_mean_ngram_score` | Fraction of character bigrams in labels (`len >= 4`) absent from the static English/Latin `_COMMON_BIGRAMS` set. | `dga_dns` |
| `dns_max_queries_per_reg_domain` | Max queries targeting the same approximated registered domain (last two labels; no PSL/network calls). | `dga_dns` (tunnelling) |
| `DGA_ML_FEATURE_NAMES` (9-element vector) | `qname_len`, `max_label_len`, `subdomain_depth`, `entropy`, `digit_ratio`, `ngram_anomaly`, `vowel_ratio`, `max_consonant_run`, `hyphen_ratio`. | Optional `DgaRandomForestScorer` (`dga_ml.py`) |

## 6. TLS / QUIC Metadata Features (No Decryption)

Computed in `backend/app/parsing/parser.py` without decrypting any application payload:

| Feature | How Computed | Consumed By |
|---|---|---|
| `tls_client_hello_count`, `tls_server_hello_count` | Counts of unencrypted TLS Handshake ClientHello / ServerHello records. | `encrypted_malware` |
| `tls_ja3_hashes` | MD5 hash of `SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats` with RFC 8701 GREASE values filtered out. | `encrypted_malware` (local `data/ja3_blocklist.csv` lookup) |
| `tls_ja3s_hashes` | MD5 hash of `SSLVersion,Cipher,Extensions` from ServerHello (when reverse direction is visible). | `encrypted_malware` (evidence & visibility note) |
| `tls_ja4_hashes` | Structured JA4 fingerprint computed from ClientHello header metadata (ALPN, cipher/extension counts, SHA-256 truncated hashes, GREASE filtered). | `encrypted_malware` (metadata evidence) |
| `tls_snis` | Unencrypted Server Name Indication strings from ClientHello extension `0x0000`. | `encrypted_malware` (explanation context) |
| `quic_packet_count` | Best-effort count of UDP long-header QUIC packets. | `encrypted_malware` (with visibility discount note for obfuscated CRYPTO frames) |

## 7. Adaptive EWMA Baseline Features (Differentiator D3)

Implemented in `backend/app/features/ewma.py` (`BaselineTracker`) with LRU bounds (`max_hosts=10_000`, `max_subnets=4_096`), default `alpha=0.2`, `warmup_samples=5`, and `sensitivity=3.0`. Each observation is scored against the **prior** baseline before updating state:

| Feature | How Computed | Consumed By |
|---|---|---|
| `baseline_warmed_up` | `True` once both `pps` and `bps` series for the entity have observed `>= warmup_samples` windows. | `ddos`, `exfiltration` |
| `baseline_pps_mean`, `baseline_pps_zscore` | Prior EWMA mean and `(value - mean) / max(sqrt(variance), 1e-6)`. | `ddos` |
| `baseline_bps_mean`, `baseline_bps_zscore` | Prior EWMA bitrate mean and z-score. | `exfiltration` |
| `baseline_ratio_mean`, `baseline_ratio_zscore` | Prior EWMA outbound/inbound byte-ratio mean and z-score. | `exfiltration` |
| `subnet_baseline_pps_zscore` | Subnet-level (`/24` IPv4, `/64` IPv6) EWMA pps z-score. | Diagnostic / subnet baseline tracking |
