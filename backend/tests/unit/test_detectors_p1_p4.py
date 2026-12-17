"""Unit tests for Detectors P1-P4, DetectorRegistry, AlertAggregator, and Alert schema."""

from __future__ import annotations

from app.alerts.aggregator import AlertAggregator
from app.core.config import Settings
from app.detectors.base import DetectorContext
from app.detectors.beaconing import BeaconingDetector
from app.detectors.ddos import DdosDetector
from app.detectors.dga_dns import DgaDnsDetector
from app.detectors.registry import build_default_registry
from app.detectors.scanning import ScanningDetector
from app.schemas.alert import Alert
from app.schemas.window import WindowFeatures


def _base_window(**kwargs: object) -> WindowFeatures:
    defaults: dict[str, object] = {
        "window_type": "tumbling_5s",
        "scope": "dst",
        "scope_key": "192.168.1.50",
        "window_start": 100.0,
        "window_end": 105.0,
        "duration_sec": 5.0,
        "first_ts": 100.0,
        "last_ts": 104.5,
        "last_packet_ingest_ts": 1.0,
        "contributing_flow_ids": ("flow-1",),
    }
    defaults.update(kwargs)
    return WindowFeatures(**defaults)  # type: ignore[arg-type]


# --- P1 DDoS ---
def test_ddos_positive_negative_lookalike_and_insufficient_evidence() -> None:
    det = DdosDetector(ctx=DetectorContext(session_id="s1"))

    # Positive (SYN flood, no reverse)
    win_no_rev = _base_window(
        dst_ip="192.168.1.50",
        packet_count=150,
        tcp_packets=150,
        pps=30.0,
        syn_only_ratio=0.95,
        ack_to_syn_ratio=0.0,
        src_ip_entropy=3.4,
        unique_src_ips=20,
        reverse_seen=False,
    )
    alerts_no_rev = det.update(win_no_rev)
    assert len(alerts_no_rev) == 1
    a1 = Alert.model_validate(alerts_no_rev[0].model_dump())
    assert a1.threat_class == "ddos"
    assert len(a1.visibility_notes) >= 1

    # Insufficient evidence check: same window WITH reverse_seen=True has higher confidence
    win_with_rev = _base_window(
        dst_ip="192.168.1.50",
        packet_count=150,
        tcp_packets=150,
        pps=30.0,
        syn_only_ratio=0.95,
        ack_to_syn_ratio=0.0,
        src_ip_entropy=3.4,
        unique_src_ips=20,
        reverse_seen=True,
    )
    alerts_with_rev = det.update(win_with_rev)
    assert len(alerts_with_rev) == 1
    assert alerts_with_rev[0].confidence > a1.confidence

    # Negative (low rate)
    assert (
        det.update(_base_window(dst_ip="192.168.1.50", packet_count=10, tcp_packets=10, pps=2.0))
        == []
    )

    # Benign look-alike (high-rate bidirectional TCP with ACKs)
    lookalike = _base_window(
        dst_ip="192.168.1.50",
        packet_count=200,
        tcp_packets=200,
        pps=40.0,
        syn_only_ratio=0.05,
        ack_to_syn_ratio=10.0,
        reverse_seen=True,
    )
    assert det.update(lookalike) == []


# --- P2 Scanning ---
def test_scanning_positive_negative_lookalike_and_insufficient_evidence() -> None:
    det = ScanningDetector(allowlist_ips={"10.99.99.99"})

    # Positive vertical scan without reverse traffic
    scan_no_rev = _base_window(
        scope="src",
        scope_key="198.51.100.5",
        src_ip="198.51.100.5",
        packet_count=30,
        tcp_packets=30,
        unique_dst_ports=30,
        unique_dst_ips=1,
        packets_per_target=1.0,
        syn_only_ratio=1.0,
        reverse_seen=False,
    )
    a_no_rev = det.update(scan_no_rev)
    assert len(a_no_rev) == 1
    assert a_no_rev[0].threat_class == "scanning"
    assert a_no_rev[0].visibility_notes

    # With reverse_seen=True -> higher confidence
    scan_rev = _base_window(
        scope="src",
        scope_key="198.51.100.5",
        src_ip="198.51.100.5",
        packet_count=30,
        tcp_packets=30,
        unique_dst_ports=30,
        unique_dst_ips=1,
        packets_per_target=1.0,
        syn_only_ratio=1.0,
        reverse_seen=True,
    )
    assert det.update(scan_rev)[0].confidence > a_no_rev[0].confidence

    # Negative (few targets)
    assert (
        det.update(
            _base_window(
                scope="src",
                src_ip="198.51.100.5",
                packet_count=6,
                unique_dst_ports=3,
                unique_dst_ips=2,
                packets_per_target=2.0,
            )
        )
        == []
    )

    # Benign look-alike: many packets per target (established sessions) + allowlisted scanner
    assert (
        det.update(
            _base_window(
                scope="src",
                src_ip="198.51.100.5",
                packet_count=300,
                tcp_packets=300,
                unique_dst_ports=20,
                unique_dst_ips=1,
                packets_per_target=15.0,
            )
        )
        == []
    )
    assert (
        det.update(
            _base_window(
                scope="src",
                src_ip="10.99.99.99",
                packet_count=30,
                tcp_packets=30,
                unique_dst_ports=30,
                packets_per_target=1.0,
            )
        )
        == []
    )


# --- P3 Beaconing ---
def test_beaconing_positive_negative_benign_periodic_and_insufficient() -> None:
    det = BeaconingDetector()

    # Positive C2 beacon without reverse traffic
    beacon_no_rev = _base_window(
        window_type="sliding_60s",
        scope="pair_port",
        scope_key="10.0.0.5->203.0.113.50:8443",
        src_ip="10.0.0.5",
        dst_ip="203.0.113.50",
        dst_port=8443,
        packet_count=12,
        tcp_packets=12,
        iat_count=11,
        iat_mean=3.0,
        iat_cv=0.08,
        iat_mad=0.15,
        iat_dominant_period=3.0,
        iat_periodicity_score=0.85,
        pkt_size_mean=96.0,
        pkt_size_cv=0.05,
        reverse_seen=False,
    )
    res_no_rev = det.update(beacon_no_rev)
    assert len(res_no_rev) == 1
    assert res_no_rev[0].threat_class == "beaconing"
    assert res_no_rev[0].visibility_notes

    # With reverse_seen=True -> higher confidence
    beacon_rev = _base_window(
        window_type="sliding_60s",
        scope="pair_port",
        scope_key="10.0.0.5->203.0.113.50:8443",
        src_ip="10.0.0.5",
        dst_ip="203.0.113.50",
        dst_port=8443,
        packet_count=12,
        tcp_packets=12,
        iat_count=11,
        iat_mean=3.0,
        iat_cv=0.08,
        iat_mad=0.15,
        iat_dominant_period=3.0,
        iat_periodicity_score=0.85,
        pkt_size_mean=96.0,
        pkt_size_cv=0.05,
        reverse_seen=True,
    )
    assert det.update(beacon_rev)[0].confidence > res_no_rev[0].confidence

    # Negative (irregular burst / too few events)
    assert (
        det.update(
            _base_window(
                window_type="sliding_60s",
                scope="pair_port",
                src_ip="10.0.0.5",
                dst_ip="203.0.113.50",
                dst_port=8443,
                packet_count=4,
                iat_count=3,
            )
        )
        == []
    )

    # Benign periodic look-alike: NTP port 123 -> downgraded confidence & suppressed
    ntp_win = _base_window(
        window_type="sliding_60s",
        scope="pair_port",
        scope_key="10.0.0.5->129.6.15.28:123",
        src_ip="10.0.0.5",
        dst_ip="129.6.15.28",
        dst_port=123,
        packet_count=12,
        udp_packets=12,
        iat_count=11,
        iat_mean=3.0,
        iat_cv=0.02,
        iat_mad=0.03,
        iat_dominant_period=3.0,
        iat_periodicity_score=0.90,
        pkt_size_mean=90.0,
        pkt_size_cv=0.0,
        reverse_seen=False,
    )
    assert det.update(ntp_win) == []
    downgraded = det.evaluate_window(ntp_win)
    assert downgraded is not None
    assert downgraded.confidence < 0.50
    assert any("allowlist" in note.lower() for note in downgraded.visibility_notes)


# --- P4 DGA / DNS ---
def test_dga_dns_positive_negative_lookalike_and_insufficient() -> None:
    det = DgaDnsDetector()

    # Positive DGA without DNS responses (missing visibility)
    dga_no_resp = _base_window(
        scope="src",
        src_ip="10.0.0.90",
        dns_query_count=12,
        dns_responses_seen=False,
        dns_nxdomain_rate=None,
        dns_max_entropy=3.8,
        dns_mean_ngram_score=0.75,
        dns_max_digit_ratio=0.40,
        dns_suspicious_qnames=("x9q7z4k2m8p5v3w1.bad.net",),
    )
    a_no_resp = det.update(dga_no_resp)
    assert len(a_no_resp) == 1
    assert a_no_resp[0].threat_class == "dga_dns"
    assert a_no_resp[0].visibility_notes

    # With DNS responses showing 90% NXDOMAIN -> higher confidence
    dga_with_resp = _base_window(
        scope="src",
        src_ip="10.0.0.90",
        dns_query_count=12,
        dns_responses_seen=True,
        dns_response_count=12,
        dns_nxdomain_count=11,
        dns_nxdomain_rate=11 / 12,
        dns_max_entropy=3.8,
        dns_mean_ngram_score=0.75,
        dns_max_digit_ratio=0.40,
        dns_suspicious_qnames=("x9q7z4k2m8p5v3w1.bad.net",),
    )
    assert det.update(dga_with_resp)[0].confidence > a_no_resp[0].confidence

    # Negative (few queries)
    assert det.update(_base_window(scope="src", src_ip="10.0.0.90", dns_query_count=2)) == []

    # Benign look-alike (many normal web DNS queries)
    benign_dns = _base_window(
        scope="src",
        src_ip="10.0.0.90",
        dns_query_count=25,
        dns_responses_seen=True,
        dns_response_count=25,
        dns_nxdomain_rate=0.0,
        dns_max_entropy=2.8,
        dns_mean_ngram_score=0.25,
        dns_max_digit_ratio=0.0,
        dns_max_label_len=12,
        dns_max_subdomain_depth=1,
        dns_txt_null_any_ratio=0.0,
        dns_max_queries_per_reg_domain=2,
    )
    assert det.update(benign_dns) == []


def test_registry_and_alert_aggregator() -> None:
    cfg = Settings(detectors_enabled=["ddos", "scanning"])
    reg = build_default_registry(cfg)
    assert reg.enabled_names() == ["ddos", "scanning"]

    det = ScanningDetector()
    agg = AlertAggregator(bucket_sec=30.0, cooldown_sec=30.0)

    w1 = _base_window(
        scope="src",
        src_ip="198.51.100.5",
        first_ts=10.0,
        last_ts=12.0,
        packet_count=20,
        tcp_packets=20,
        unique_dst_ports=20,
        packets_per_target=1.0,
        syn_only_ratio=1.0,
        contributing_flow_ids=("flow-1",),
    )
    w2 = _base_window(
        scope="src",
        src_ip="198.51.100.5",
        first_ts=15.0,
        last_ts=18.0,
        packet_count=25,
        tcp_packets=25,
        unique_dst_ports=25,
        packets_per_target=1.0,
        syn_only_ratio=1.0,
        contributing_flow_ids=("flow-2",),
    )
    w3 = _base_window(
        scope="src",
        src_ip="198.51.100.5",
        first_ts=20.0,
        last_ts=24.0,
        packet_count=30,
        tcp_packets=30,
        unique_dst_ports=30,
        packets_per_target=1.0,
        syn_only_ratio=1.0,
        contributing_flow_ids=("flow-3",),
    )

    out1 = agg.process(det.update(w1))
    out2 = agg.process(det.update(w2))
    out3 = agg.process(det.update(w3))

    assert len(out1) == 1
    assert out2 == [] and out3 == []
    assert agg.suppressed_count == 2
    active = agg.active_alerts()
    assert len(active) == 1
    assert set(active[0].flow_ids) == {"flow-1", "flow-2", "flow-3"}
    assert active[0].severity in ("high", "critical")  # escalated from 3 hits


def test_exported_alert_schema_matches_model() -> None:
    import json
    from pathlib import Path

    schema_path = Path(__file__).resolve().parents[3] / "docs" / "alert_schema.json"
    exported = json.loads(schema_path.read_text(encoding="utf-8"))
    assert exported == Alert.model_json_schema()
