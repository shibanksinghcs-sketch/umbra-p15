"""Unit tests for P5 Exfiltration and P6 EncryptedMalware detectors."""

from __future__ import annotations

from pathlib import Path

from app.core.config import Settings
from app.detectors.base import DetectorContext
from app.detectors.encrypted_malware import EncryptedMalwareDetector
from app.detectors.exfiltration import ExfiltrationDetector
from app.detectors.registry import build_default_registry
from app.schemas.alert import Alert
from app.schemas.window import WindowFeatures


def _base_pair_window(**kwargs: object) -> WindowFeatures:
    defaults: dict[str, object] = {
        "window_type": "sliding_60s",
        "scope": "pair_port",
        "scope_key": "10.0.0.5->198.51.100.200:9000",
        "src_ip": "10.0.0.5",
        "dst_ip": "198.51.100.200",
        "dst_port": 9000,
        "window_start": 100.0,
        "window_end": 160.0,
        "duration_sec": 60.0,
        "first_ts": 100.0,
        "last_ts": 108.0,
        "last_packet_ingest_ts": 1.0,
        "contributing_flow_ids": ("flow-10",),
    }
    defaults.update(kwargs)
    return WindowFeatures(**defaults)  # type: ignore[arg-type]


# --- P5 Exfiltration ---
def test_exfiltration_positive_negative_lookalike_and_insufficient() -> None:
    det = ExfiltrationDetector(
        ctx=DetectorContext(session_id="s-p5"),
        allowlist_ips={"10.99.0.10"},
    )

    # Positive with bidirectional visibility + high byte ratio + warmed baseline
    pos_rev = _base_pair_window(
        packet_count=120,
        tcp_packets=120,
        outbound_bytes=250_000,
        inbound_bytes=5_000,
        outbound_inbound_ratio=50.0,
        reverse_seen=True,
        baseline_warmed_up=True,
        baseline_ratio_zscore=5.2,
    )
    res_rev = det.update(pos_rev)
    assert len(res_rev) == 1
    a_rev = Alert.model_validate(res_rev[0].model_dump())
    assert a_rev.threat_class == "exfiltration"

    # Insufficient evidence: one-way capture (no inbound return traffic, cold baseline)
    pos_one_way = _base_pair_window(
        packet_count=120,
        tcp_packets=120,
        outbound_bytes=250_000,
        inbound_bytes=0,
        outbound_inbound_ratio=None,
        reverse_seen=False,
        baseline_warmed_up=False,
    )
    res_one_way = det.update(pos_one_way)
    assert len(res_one_way) == 1
    assert res_one_way[0].confidence < a_rev.confidence
    assert len(res_one_way[0].visibility_notes) >= 2

    # Negative: fails volume/duration gates
    assert (
        det.update(
            _base_pair_window(
                packet_count=20,
                outbound_bytes=15_000,
                first_ts=100.0,
                last_ts=101.0,
            )
        )
        == []
    )

    # Benign look-alike 1: normal download/symmetric traffic (inbound > outbound)
    assert (
        det.update(
            _base_pair_window(
                packet_count=200,
                outbound_bytes=150_000,
                inbound_bytes=300_000,
                outbound_inbound_ratio=0.5,
                reverse_seen=True,
            )
        )
        == []
    )

    # Benign look-alike 2: authorized backup destination (port 873 / allowlist IP)
    backup_win = _base_pair_window(
        dst_ip="10.99.0.10",
        dst_port=873,
        packet_count=200,
        tcp_packets=200,
        outbound_bytes=400_000,
        inbound_bytes=1_000,
        outbound_inbound_ratio=400.0,
        reverse_seen=True,
        baseline_warmed_up=True,
        baseline_ratio_zscore=4.0,
    )
    assert det.update(backup_win) == []
    downgraded = det.evaluate_window(backup_win)
    assert downgraded is not None
    assert downgraded.confidence < 0.45
    assert any("allowlist" in n.lower() for n in downgraded.visibility_notes)


# --- P6 Encrypted Malware ---
def test_encrypted_malware_positive_negative_and_insufficient() -> None:
    blocklist_path = Path(__file__).resolve().parents[3] / "data" / "ja3_blocklist.csv"
    det = EncryptedMalwareDetector(
        ctx=DetectorContext(session_id="s-p6"),
        blocklist_path=blocklist_path,
    )

    # Positive: JA3 blocklist hit WITH ServerHello (JA3S) observed
    pos_with_sh = _base_pair_window(
        dst_ip="203.0.113.199",
        dst_port=443,
        packet_count=10,
        tcp_packets=10,
        iat_count=9,
        iat_mean=1.0,
        iat_cv=0.05,
        pkt_size_mean=120.0,
        pkt_size_cv=0.04,
        tls_client_hello_count=1,
        tls_server_hello_count=1,
        tls_ja3_hashes=("ada70206e40642a3e4461f35503241d5",),
        tls_ja3s_hashes=("f4febc55ea12b31ae17cfb7e614afda8",),
        tls_ja4_hashes=("t10d120300_abc123456789_def123456789",),
        tls_snis=("c2.example.invalid",),
        reverse_seen=True,
    )
    res_full = det.update(pos_with_sh)
    assert len(res_full) == 1
    a_full = Alert.model_validate(res_full[0].model_dump())
    assert a_full.threat_class == "encrypted_malware"
    assert any("never decrypted" in n.lower() for n in a_full.visibility_notes)

    # Insufficient evidence: one-way capture without ServerHello (reverse_seen=False)
    pos_no_sh = _base_pair_window(
        dst_ip="203.0.113.199",
        dst_port=443,
        packet_count=10,
        tcp_packets=10,
        iat_count=9,
        iat_mean=1.0,
        iat_cv=0.05,
        pkt_size_mean=120.0,
        pkt_size_cv=0.04,
        tls_client_hello_count=1,
        tls_server_hello_count=0,
        tls_ja3_hashes=("ada70206e40642a3e4461f35503241d5",),
        tls_ja4_hashes=("t10d120300_abc123456789_def123456789",),
        reverse_seen=False,
    )
    res_one_way = det.update(pos_no_sh)
    assert len(res_one_way) == 1
    assert res_one_way[0].confidence < a_full.confidence
    assert any("serverhello" in n.lower() for n in res_one_way[0].visibility_notes)

    # Negative: benign TLS ClientHello with non-blocklisted JA3 and irregular sizes
    benign_tls = _base_pair_window(
        dst_ip="93.184.216.34",
        dst_port=443,
        packet_count=12,
        tcp_packets=12,
        iat_count=11,
        iat_mean=0.2,
        iat_cv=0.9,
        pkt_size_mean=720.0,
        pkt_size_cv=0.65,
        tls_client_hello_count=1,
        tls_server_hello_count=1,
        tls_ja3_hashes=("00000000000000000000000000000000",),
        reverse_seen=True,
    )
    assert det.update(benign_tls) == []

    # Registry includes all 6 detectors
    reg = build_default_registry(Settings())
    assert set(reg.enabled_names()) == {
        "ddos",
        "scanning",
        "beaconing",
        "dga_dns",
        "exfiltration",
        "encrypted_malware",
    }
