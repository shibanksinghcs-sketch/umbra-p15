"""End-to-end Milestone 5 test: upload SYNTHETIC PCAP -> replay -> REST API + WebSockets."""

from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient
from scripts.gen_traffic import generate_scenario

from app.core.config import Settings
from app.main import create_app


def test_e2e_upload_replay_rest_and_websocket_alerts(tmp_path: Path) -> None:
    gen_dir = tmp_path / "generated"
    pcap_path, _manifest_path = generate_scenario("syn_flood", gen_dir, seed=42)

    settings = Settings(
        db_url=f"sqlite:///{tmp_path / 'e2e_m5.db'}",
        upload_dir=tmp_path / "uploads",
        samples_dir=tmp_path / "samples",
        detectors_enabled=["ddos", "scanning", "beaconing", "dga_dns"],
    )
    app = create_app(settings)

    with (
        TestClient(app) as client,
        client.websocket_connect("/ws/alerts") as ws_alerts,
        client.websocket_connect("/ws/stats") as ws_stats,
    ):
        # Initial stats frame on connect
        init_stats = ws_stats.receive_json()
        assert "stats" in init_stats and "metrics" in init_stats

        with pcap_path.open("rb") as fh:
            upload_resp = client.post(
                "/api/sessions",
                files={"file": ("syn_flood.pcap", fh, "application/octet-stream")},
                data={"speed": "max", "data_origin": "SYNTHETIC"},
            )
        assert upload_resp.status_code == 201
        session_id = upload_resp.json()["session_id"]

        # Wait for completion via GET /api/sessions/{id}
        session_data = {}
        for _ in range(60):
            res = client.get(f"/api/sessions/{session_id}")
            assert res.status_code == 200
            session_data = res.json()
            if session_data["status"] == "completed":
                break
            time.sleep(0.05)

        assert session_data["status"] == "completed"
        assert session_data["packets_processed"] == 160
        assert session_data["data_origin"] == "SYNTHETIC"

        # Receive pushed alert over /ws/alerts
        ws_alert = ws_alerts.receive_json()
        assert ws_alert["session_id"] == session_id
        assert ws_alert["threat_class"] == "ddos"
        assert ws_alert["data_origin"] == "SYNTHETIC"
        assert 0.0 <= ws_alert["confidence"] <= 1.0
        assert ws_alert["detection_latency_ms"] >= 0.0

        # Verify REST /api/alerts matches
        rest_alerts = client.get("/api/alerts", params={"session_id": session_id})
        assert rest_alerts.status_code == 200
        items = rest_alerts.json()["items"]
        assert len(items) >= 1
        assert any(a["alert_id"] == ws_alert["alert_id"] for a in items)
        assert all(a["data_origin"] == "SYNTHETIC" for a in items)

        # Verify REST /api/reports/{session}.json
        report = client.get(f"/api/reports/{session_id}.json")
        assert report.status_code == 200
        rep_json = report.json()
        assert rep_json["session"]["data_origin"] == "SYNTHETIC"
        assert len(rep_json["alerts"]) >= 1
