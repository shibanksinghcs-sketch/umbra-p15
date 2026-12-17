"""Unit tests for SQLite/SQLAlchemy repository persistence, indexes, filters, and retention."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import inspect

from app.schemas.alert import Alert, EvidenceItem, EvidenceLevelSummary
from app.schemas.api import FlowSummaryItem, MetricsSnapshotSchema, SessionRecord
from app.storage.repository import StorageRepository
from app.storage.sqlite_repo import SqlAlchemyRepository


def _make_session(
    session_id: str, created_at: datetime, status: str = "completed"
) -> SessionRecord:
    return SessionRecord(
        session_id=session_id,
        status=status,  # type: ignore[arg-type]
        source_type="upload",
        source_path=f"/tmp/{session_id}.pcap",
        filename=f"{session_id}.pcap",
        speed="max",
        data_origin="SYNTHETIC",
        created_at=created_at,
        started_at=created_at,
        completed_at=created_at if status == "completed" else None,
    )


def _make_alert(
    alert_id: str,
    session_id: str,
    ts: datetime,
    *,
    threat_class: str = "ddos",
    severity: str = "high",
    confidence: float = 0.85,
    src_ip: str = "198.51.100.10",
    dst_ip: str = "192.168.1.50",
) -> Alert:
    return Alert(
        alert_id=alert_id,
        timestamp=ts,
        flow_id="flow-1",
        flow_ids=["flow-1"],
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=None,
        dst_port=80,
        protocol="TCP",
        threat_class=threat_class,  # type: ignore[arg-type]
        severity=severity,  # type: ignore[arg-type]
        confidence=confidence,
        evidence_level_summary=EvidenceLevelSummary(observed=1, indicator=0, inferred=0),
        detector=threat_class,
        model_version="0.1.0-rules",
        evidence=[
            EvidenceItem(
                feature="pps",
                value=50.0,
                threshold=16.0,
                description="Packet rate",
                evidence_level="observed",
            )
        ],
        explanation="Test alert",
        recommended_steps=["Verify ACLs"],
        visibility_notes=["No reverse traffic"],
        detection_latency_ms=1.5,
        data_origin="SYNTHETIC",
        session_id=session_id,
    )


def test_sqlite_repository_indexes_crud_filters_and_retention(tmp_path: Path) -> None:
    db_file = tmp_path / "umbra_test.db"
    repo = SqlAlchemyRepository(f"sqlite:///{db_file}")
    assert isinstance(repo, StorageRepository)
    repo.init_db()

    try:
        # Verify required indexes on alerts table
        insp = inspect(repo.engine)
        alert_indexes = {idx["name"]: idx["column_names"] for idx in insp.get_indexes("alerts")}
        indexed_cols = {col for cols in alert_indexes.values() for col in cols}
        assert {"timestamp", "threat_class", "severity", "src_ip"}.issubset(indexed_cols)

        t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        repo.create_session(_make_session("s1", t0))
        repo.create_session(_make_session("s2", t0 + timedelta(minutes=1)))
        repo.create_session(_make_session("s3", t0 + timedelta(minutes=2), status="running"))

        a1 = _make_alert("a1", "s1", t0, threat_class="ddos", severity="high", confidence=0.9)
        a2 = _make_alert(
            "a2",
            "s2",
            t0 + timedelta(minutes=1),
            threat_class="scanning",
            severity="medium",
            confidence=0.6,
            src_ip="203.0.113.5",
        )
        repo.upsert_alert(a1)
        repo.upsert_alert(a2)

        # Upsert merge update on a1
        a1_updated = a1.model_copy(update={"severity": "critical", "confidence": 0.95})
        repo.upsert_alert(a1_updated)
        fetched = repo.get_alert("a1")
        assert fetched is not None
        assert fetched.severity == "critical"
        assert fetched.confidence == 0.95

        # Filters
        by_class, total = repo.list_alerts(threat_class="scanning")
        assert total == 1 and by_class[0].alert_id == "a2"

        by_conf, total = repo.list_alerts(min_confidence=0.8)
        assert total == 1 and by_conf[0].alert_id == "a1"

        by_ip, total = repo.list_alerts(ip="203.0.113.5")
        assert total == 1 and by_ip[0].alert_id == "a2"

        by_time, total = repo.list_alerts(
            start_time=t0 + timedelta(seconds=30),
            end_time=t0 + timedelta(minutes=2),
        )
        assert total == 1 and by_time[0].alert_id == "a2"

        # Flows summary upsert and filter
        repo.upsert_flows(
            "s1",
            [
                FlowSummaryItem(
                    session_id="s1",
                    flow_id="flow-1",
                    src_ip="198.51.100.10",
                    src_port=12345,
                    dst_ip="192.168.1.50",
                    dst_port=80,
                    protocol="TCP",
                    packets=100,
                    bytes=6400,
                    first_ts=10.0,
                    last_ts=14.0,
                    reverse_seen=False,
                    tcp_flags={"SYN": 100},
                    iat_mean=0.04,
                    iat_stddev=0.01,
                    updated_at=t0,
                )
            ],
        )
        flows, f_total = repo.list_flows(session_id="s1", protocol="tcp", port=80)
        assert f_total == 1 and flows[0].packets == 100

        # Metrics snapshots
        for i in range(4):
            repo.add_metrics_snapshot(
                MetricsSnapshotSchema(
                    session_id="s1",
                    timestamp=t0 + timedelta(seconds=i),
                    queue_depth=i,
                    queue_maxsize=100,
                    packets_per_sec=100.0 + i,
                )
            )
        snaps = repo.list_metrics_snapshots(session_id="s1", limit=10)
        assert len(snaps) == 4

        # Retention pruning: keep max 1 completed session (s2 kept, s1 deleted; s3 active kept)
        deleted = repo.enforce_retention(
            max_sessions=1, max_alerts=10, max_flows=10, max_metrics=2
        )
        assert deleted["sessions"] == 1
        assert repo.get_session("s1") is None
        assert repo.get_session("s2") is not None
        assert repo.get_session("s3") is not None
    finally:
        repo.close()
