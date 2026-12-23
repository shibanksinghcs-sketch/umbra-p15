"""Integration tests for Milestone 5 REST endpoints, upload validation, and pause/stop."""

from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient
from scripts.gen_traffic import generate_scenario
from scripts.pcap_writer import StreamingPcapWriter, build_eth_ipv4_tcp_frame

from app.core.config import Settings
from app.main import create_app
from app.schemas.packet import TH_SYN


def _test_settings(tmp_path: Path, **overrides: object) -> Settings:
    defaults: dict[str, object] = {
        "db_url": f"sqlite:///{tmp_path / 'api_test.db'}",
        "upload_dir": tmp_path / "uploads",
        "samples_dir": tmp_path / "samples",
        "max_upload_mb": 1,
    }
    defaults.update(overrides)
    return Settings(**defaults)  # type: ignore[arg-type]


def test_upload_validation_and_cors(tmp_path: Path) -> None:
    app = create_app(_test_settings(tmp_path))
    with TestClient(app) as client:
        # 0) Missing or invalid data_origin rejected on upload (must not default silently)
        valid_head = b"\xd4\xc3\xb2\xa1" + b"\x00" * 20
        res_missing_origin = client.post(
            "/api/sessions",
            files={"file": ("capture.pcap", valid_head, "application/octet-stream")},
        )
        assert res_missing_origin.status_code == 422

        res_bad_origin = client.post(
            "/api/sessions",
            files={"file": ("capture.pcap", valid_head, "application/octet-stream")},
            data={"data_origin": "LIVE"},
        )
        assert res_bad_origin.status_code == 422

        res_blank_origin = client.post(
            "/api/sessions",
            files={"file": ("capture.pcap", valid_head, "application/octet-stream")},
            data={"data_origin": "   "},
        )
        assert res_blank_origin.status_code == 422
        assert not list((tmp_path / "uploads").glob("*"))

        # 1) Invalid extension rejected
        bad_payload = b"\xd4\xc3\xb2\xa1" + b"\x00" * 20
        res_ext = client.post(
            "/api/sessions",
            files={"file": ("malware.exe", bad_payload, "application/octet-stream")},
            data={"data_origin": "SYNTHETIC"},
        )
        assert res_ext.status_code == 400

        # 2) Valid extension but invalid magic bytes rejected
        res_magic = client.post(
            "/api/sessions",
            files={"file": ("fake.pcap", b"NOT_A_PCAP_HEADER_DATA", "application/octet-stream")},
            data={"data_origin": "REAL_CAPTURE"},
        )
        assert res_magic.status_code == 400

        # 3) Oversized upload (> 1 MB) rejected with 413
        oversized = b"\xd4\xc3\xb2\xa1" + (b"\x00" * (1024 * 1024 + 64))
        res_size = client.post(
            "/api/sessions",
            files={"file": ("big.pcap", oversized, "application/octet-stream")},
            data={"data_origin": "SYNTHETIC"},
        )
        assert res_size.status_code == 413

        # 4) Sample path traversal rejected
        res_trav = client.post(
            "/api/sessions",
            json={"sample_name": "../secret.pcap", "speed": "max"},
        )
        assert res_trav.status_code == 400

        # 5) Strict CORS check
        cors_ok = client.options(
            "/api/health",
            headers={
                "Origin": "http://127.0.0.1:5173",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert cors_ok.headers.get("access-control-allow-origin") == "http://127.0.0.1:5173"

        cors_bad = client.options(
            "/api/health",
            headers={
                "Origin": "https://untrusted.example",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert cors_bad.headers.get("access-control-allow-origin") is None


def test_sample_session_endpoints_filters_metrics_and_report(tmp_path: Path) -> None:
    samples_dir = tmp_path / "samples"
    generate_scenario("port_scan_vertical", samples_dir, seed=42)

    app = create_app(_test_settings(tmp_path, samples_dir=samples_dir))
    with TestClient(app) as client:
        samples_resp = client.get("/api/samples")
        assert samples_resp.status_code == 200
        samples = samples_resp.json()
        assert len(samples) == 1
        assert samples[0]["name"] == "port_scan_vertical.pcap"
        assert samples[0]["data_origin"] == "SYNTHETIC"

        create_resp = client.post(
            "/api/sessions",
            json={"sample_name": "port_scan_vertical.pcap", "speed": "max"},
        )
        assert create_resp.status_code == 201
        session_id = create_resp.json()["session_id"]

        # Poll briefly until background replay completes
        status_data = {}
        for _ in range(50):
            r = client.get(f"/api/sessions/{session_id}")
            assert r.status_code == 200
            status_data = r.json()
            if status_data["status"] == "completed":
                break
            time.sleep(0.05)

        assert status_data["status"] == "completed"
        assert status_data["packets_processed"] == 30
        assert status_data["data_origin"] == "SYNTHETIC"

        # Alerts filter checks (including severity and time range)
        alerts_resp = client.get(
            "/api/alerts",
            params={
                "session_id": session_id,
                "threat_class": "scanning",
                "severity": "medium",
                "min_confidence": 0.4,
                "ip": "198.51.100.88",
                "start_time": "2020-01-01T00:00:00Z",
                "end_time": "2030-01-01T00:00:00Z",
            },
        )
        assert alerts_resp.status_code == 200
        alerts_payload = alerts_resp.json()
        assert alerts_payload["total"] >= 1
        alert_obj = alerts_payload["items"][0]
        assert alert_obj["data_origin"] == "SYNTHETIC"

        detail_resp = client.get(f"/api/alerts/{alert_obj['alert_id']}")
        assert detail_resp.status_code == 200
        assert detail_resp.json()["alert_id"] == alert_obj["alert_id"]
        assert client.get("/api/alerts/nonexistent").status_code == 404

        # Flows filters & pagination
        flows_resp = client.get(
            "/api/flows",
            params={
                "session_id": session_id,
                "ip": "198.51.100.88",
                "protocol": "TCP",
                "reverse_seen": False,
                "limit": 5,
                "offset": 0,
            },
        )
        assert flows_resp.status_code == 200
        flows_payload = flows_resp.json()
        assert flows_payload["total"] == 30
        assert len(flows_payload["items"]) == 5

        # Stats & Metrics
        stats_resp = client.get("/api/stats", params={"session_id": session_id})
        assert stats_resp.status_code == 200
        stats = stats_resp.json()
        assert stats["packets_processed"] == 30
        assert stats["flows_count"] == 30
        assert stats["alerts_count"] >= 1
        assert stats["protocol_mix"]["TCP"] == 30

        metrics_resp = client.get("/api/metrics", params={"session_id": session_id})
        assert metrics_resp.status_code == 200
        cur_m = metrics_resp.json()["current"]
        assert cur_m["queue_maxsize"] == 10000
        assert cur_m["dropped_packets"] == 0
        assert cur_m["packets_per_sec"] > 0.0
        assert cur_m["flows_per_sec"] > 0.0
        assert cur_m["memory_rss_mb"] > 0.0
        assert cur_m["latency_p50_ms"] >= 0.0
        assert cur_m["latency_p95_ms"] >= cur_m["latency_p50_ms"]
        assert cur_m["latency_p99_ms"] >= cur_m["latency_p95_ms"]

        # Benchmark endpoint (empty until Milestone 8 generates benchmark JSON)
        bench_resp = client.get("/api/benchmark")
        assert bench_resp.status_code == 200
        assert bench_resp.json()["available"] in (True, False)

        # JSON report
        report_resp = client.get(f"/api/reports/{session_id}.json")
        assert report_resp.status_code == 200
        report = report_resp.json()
        assert report["passive_only"] is True
        assert report["session"]["session_id"] == session_id
        assert len(report["alerts"]) >= 1
        assert client.get("/api/reports/unknown.json").status_code == 404

        # Printable HTML report
        html_resp = client.get(f"/api/reports/{session_id}.html")
        assert html_resp.status_code == 200
        assert "text/html" in html_resp.headers.get("content-type", "")
        html_body = html_resp.text
        assert session_id in html_body
        assert "SYNTHETIC" in html_body
        assert "What could not be observed" in html_body
        assert "Pipeline Health" in html_body
        assert "suspicious indicators" in html_body
        assert "First evidence:" in html_body
        assert "Last evidence:" in html_body
        assert client.get("/api/reports/unknown.html").status_code == 404


def test_html_report_escapes_untrusted_text(tmp_path: Path) -> None:
    from datetime import datetime, timezone

    from app.reporting.html_report import render_html_report
    from app.schemas.alert import Alert, EvidenceItem, summarize_evidence_levels
    from app.schemas.api import (
        MetricsSnapshotSchema,
        SessionJsonReport,
        SessionRecord,
        StatsResponse,
    )

    now = datetime.now(timezone.utc)
    ev = [
        EvidenceItem(
            feature="dns_qname",
            value="<script>alert(1)</script>",
            threshold="benign",
            description="Test <b>escape</b>",
            evidence_level="observed",
        )
    ]
    alert = Alert(
        alert_id="a-xss-1",
        timestamp=now,
        flow_id="f1",
        flow_ids=["f1"],
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        protocol="UDP",
        threat_class="dga_dns",
        severity="low",
        confidence=0.5,
        evidence_level_summary=summarize_evidence_levels(ev),
        detector="dga_dns",
        model_version="test",
        evidence=ev,
        explanation="<img src=x onerror=alert(2)>",
        visibility_notes=["<script>note</script>"],
        recommended_steps=["Verify <i>domain</i>"],
        detection_latency_ms=1.0,
        data_origin="SYNTHETIC",
        session_id="ses-xss",
    )
    report = SessionJsonReport(
        generated_at=now,
        session=SessionRecord(
            session_id="ses-xss",
            status="completed",
            source_type="upload",
            source_path="/tmp/x.pcap",
            filename="<svg/onload=alert(3)>.pcap",
            speed="max",
            data_origin="SYNTHETIC",
            created_at=now,
        ),
        stats=StatsResponse(session_id="ses-xss", data_origin="SYNTHETIC"),
        metrics=MetricsSnapshotSchema(session_id="ses-xss", timestamp=now),
        alerts=[alert],
    )
    html_out = render_html_report(report)
    assert "<script>alert(1)</script>" not in html_out
    assert "<img src=x onerror=alert(2)>" not in html_out
    assert "<svg/onload=alert(3)>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "&lt;img src=x onerror=alert(2)&gt;" in html_out


def test_session_pause_resume_and_stop(tmp_path: Path) -> None:
    pcap_path = tmp_path / "slow.pcap"
    frame = build_eth_ipv4_tcp_frame("10.0.0.1", "10.0.0.2", 4444, 80, flags=TH_SYN)
    # 10 packets spaced 0.5s apart -> 4.5s total at 1x speed
    with StreamingPcapWriter(pcap_path) as writer:
        for i in range(10):
            writer.write_packet(1000.0 + i * 0.5, frame)

    app = create_app(_test_settings(tmp_path))
    with TestClient(app) as client:
        with pcap_path.open("rb") as fh:
            resp = client.post(
                "/api/sessions",
                files={"file": ("slow.pcap", fh, "application/octet-stream")},
                data={"speed": "1x", "data_origin": "SYNTHETIC"},
            )
        assert resp.status_code == 201
        sid = resp.json()["session_id"]

        time.sleep(0.2)
        p_resp = client.post(f"/api/sessions/{sid}/pause")
        assert p_resp.status_code == 200
        assert p_resp.json()["status"] == "paused"

        # Pausing an already paused session -> 409
        assert client.post(f"/api/sessions/{sid}/pause").status_code == 409

        r_resp = client.post(f"/api/sessions/{sid}/resume")
        assert r_resp.status_code == 200
        assert r_resp.json()["status"] == "running"

        s_resp = client.post(f"/api/sessions/{sid}/stop")
        assert s_resp.status_code == 200
        assert s_resp.json()["status"] == "stopped"
        assert s_resp.json()["packets_processed"] < 10
