"""Windowed feature schema emitted by WindowManager and consumed by Detectors."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

WindowType = Literal["tumbling_5s", "sliding_60s"]
WindowScope = Literal["global", "src", "dst", "pair_port"]


@dataclass(slots=True)
class WindowFeatures:
    """Aggregated streaming features for one window and scope."""

    window_type: WindowType
    scope: WindowScope
    scope_key: str
    window_start: float
    window_end: float
    duration_sec: float

    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None

    first_ts: float = 0.0
    last_ts: float = 0.0
    last_packet_ingest_ts: float | None = None
    contributing_flow_ids: tuple[str, ...] = ()

    # Volume and protocol mix
    packet_count: int = 0
    byte_count: int = 0
    pps: float = 0.0
    bps: float = 0.0
    tcp_packets: int = 0
    udp_packets: int = 0
    other_packets: int = 0

    # TCP flags
    syn_count: int = 0
    ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    syn_only_count: int = 0
    syn_only_ratio: float = 0.0
    ack_to_syn_ratio: float | None = None

    # Diversity and entropy
    src_ip_entropy: float = 0.0
    unique_src_ips: int = 0
    unique_dst_ips: int = 0
    unique_dst_ports: int = 0
    unique_targets: int = 0
    packets_per_target: float = 0.0

    # UDP amplification indicators
    udp_reflector_packets: int = 0
    udp_reflector_bytes: int = 0
    udp_reflector_ports: tuple[int, ...] = ()

    # Unidirectional visibility flags
    reverse_seen: bool = False
    dns_responses_seen: bool = False

    # Inter-arrival and packet-size statistics
    iat_count: int = 0
    iat_mean: float = 0.0
    iat_stddev: float = 0.0
    iat_cv: float = 0.0
    iat_mad: float = 0.0
    iat_dominant_period: float | None = None
    iat_periodicity_score: float = 0.0
    pkt_size_mean: float = 0.0
    pkt_size_stddev: float = 0.0
    pkt_size_cv: float = 0.0
    common_dst_ports: tuple[int, ...] = ()

    # DNS lexical and query-rate features
    dns_query_count: int = 0
    dns_response_count: int = 0
    dns_nxdomain_count: int = 0
    dns_nxdomain_rate: float | None = None
    dns_txt_null_any_count: int = 0
    dns_txt_null_any_ratio: float = 0.0
    dns_max_entropy: float = 0.0
    dns_mean_entropy: float = 0.0
    dns_max_label_len: int = 0
    dns_max_qname_len: int = 0
    dns_max_subdomain_depth: int = 0
    dns_max_digit_ratio: float = 0.0
    dns_mean_ngram_score: float = 0.0
    dns_max_queries_per_reg_domain: int = 0
    dns_suspicious_qnames: tuple[str, ...] = ()
    dns_qnames_sample: tuple[str, ...] = ()

    # Directional byte ratio (populated when bidirectional traffic is observed)
    outbound_bytes: int = 0
    inbound_bytes: int = 0
    outbound_inbound_ratio: float | None = None

    # Encrypted session metadata (TLS/QUIC, no payload decryption)
    tls_client_hello_count: int = 0
    tls_server_hello_count: int = 0
    tls_ja3_hashes: tuple[str, ...] = ()
    tls_ja3s_hashes: tuple[str, ...] = ()
    tls_ja4_hashes: tuple[str, ...] = ()
    tls_snis: tuple[str, ...] = ()
    quic_packet_count: int = 0

    # Adaptive EWMA baseline comparisons
    baseline_warmed_up: bool = False
    baseline_pps_mean: float | None = None
    baseline_pps_zscore: float = 0.0
    baseline_bps_mean: float | None = None
    baseline_bps_zscore: float = 0.0
    baseline_ratio_mean: float | None = None
    baseline_ratio_zscore: float = 0.0
    subnet_baseline_pps_zscore: float = 0.0

    # Extra diagnostic metadata (never payloads)
    extra: dict[str, float | int | str] = field(default_factory=dict)
