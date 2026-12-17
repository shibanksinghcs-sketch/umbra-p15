"""SQLite/SQLAlchemy implementation of StorageRepository."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast

from sqlalchemy import create_engine, delete, event, func, or_, select
from sqlalchemy.engine import CursorResult, Engine
from sqlalchemy.orm import Session, sessionmaker

from app.schemas.alert import (
    Alert,
    DataOrigin,
    EvidenceItem,
    EvidenceLevel,
    EvidenceLevelSummary,
    Severity,
    ThreatClass,
)
from app.schemas.api import (
    FlowSummaryItem,
    MetricsSnapshotSchema,
    ReplaySpeedStr,
    SessionRecord,
    SessionStatus,
    SourceType,
    TopTalker,
)
from app.storage.models import (
    AlertRow,
    Base,
    ConfigSnapshotRow,
    EvidenceRow,
    FlowSummaryRow,
    MetricsSnapshotRow,
    SessionRow,
)


def _ensure_sqlite_parent_dir(db_url: str) -> None:
    """Create parent directory for file-backed SQLite URLs if missing."""
    prefix = "sqlite:///"
    if not db_url.startswith(prefix):
        return
    raw_path = db_url[len(prefix) :]
    if raw_path in ("", ":memory:") or raw_path.startswith("file::memory:"):
        return
    db_path = Path(raw_path)
    if db_path.parent:
        db_path.parent.mkdir(parents=True, exist_ok=True)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class SqlAlchemyRepository:
    """SQLAlchemy repository supporting SQLite (with WAL & FK enforcement) or SQL DBs."""

    def __init__(self, db_url: str) -> None:
        self.db_url = db_url
        _ensure_sqlite_parent_dir(db_url)

        connect_args: dict[str, Any] = {}
        if db_url.startswith("sqlite"):
            connect_args["check_same_thread"] = False

        self.engine: Engine = create_engine(
            db_url,
            connect_args=connect_args,
            future=True,
        )

        if db_url.startswith("sqlite"):

            @event.listens_for(self.engine, "connect")
            def _set_sqlite_pragmas(dbapi_conn: Any, _conn_record: Any) -> None:
                cursor = dbapi_conn.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                if ":memory:" not in db_url:
                    cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA synchronous=NORMAL")
                cursor.close()

        self._session_factory = sessionmaker(
            bind=self.engine,
            expire_on_commit=False,
            class_=Session,
        )

    def init_db(self) -> None:
        """Create tables and indexes if they do not exist."""
        Base.metadata.create_all(self.engine)

    def close(self) -> None:
        """Dispose SQLAlchemy connection pool."""
        self.engine.dispose()

    def create_session(self, record: SessionRecord) -> SessionRecord:
        with self._session_factory() as db:
            row = SessionRow(
                session_id=record.session_id,
                status=record.status,
                source_type=record.source_type,
                source_path=record.source_path,
                filename=record.filename,
                speed=record.speed,
                data_origin=record.data_origin,
                created_at=_as_utc(record.created_at),
                started_at=_as_utc(record.started_at) if record.started_at else None,
                completed_at=_as_utc(record.completed_at) if record.completed_at else None,
                error=record.error,
                packets_parsed=record.packets_parsed,
                packets_processed=record.packets_processed,
                packets_skipped=record.packets_skipped,
                packets_malformed=record.packets_malformed,
                bytes_total=record.bytes_total,
                flows_count=record.flows_count,
                alerts_count=record.alerts_count,
            )
            db.add(row)
            db.commit()
        return record

    def update_session(self, record: SessionRecord) -> SessionRecord:
        with self._session_factory() as db:
            row = db.get(SessionRow, record.session_id)
            if row is None:
                return self.create_session(record)
            row.status = record.status
            row.started_at = _as_utc(record.started_at) if record.started_at else None
            row.completed_at = _as_utc(record.completed_at) if record.completed_at else None
            row.error = record.error
            row.packets_parsed = record.packets_parsed
            row.packets_processed = record.packets_processed
            row.packets_skipped = record.packets_skipped
            row.packets_malformed = record.packets_malformed
            row.bytes_total = record.bytes_total
            row.flows_count = record.flows_count
            row.alerts_count = record.alerts_count
            db.commit()
        return record

    def get_session(self, session_id: str) -> SessionRecord | None:
        with self._session_factory() as db:
            row = db.get(SessionRow, session_id)
            if row is None:
                return None
            return self._row_to_session(row)

    def list_sessions(self, *, limit: int = 50, offset: int = 0) -> list[SessionRecord]:
        with self._session_factory() as db:
            stmt = (
                select(SessionRow)
                .order_by(SessionRow.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
            rows = db.scalars(stmt).all()
            return [self._row_to_session(r) for r in rows]

    def upsert_alert(self, alert: Alert) -> None:
        with self._session_factory() as db:
            row = db.get(AlertRow, alert.alert_id)
            if row is None:
                row = AlertRow(
                    alert_id=alert.alert_id,
                    session_id=alert.session_id,
                    timestamp=_as_utc(alert.timestamp),
                    flow_id=alert.flow_id,
                    flow_ids_json=json.dumps(alert.flow_ids),
                    src_ip=alert.src_ip,
                    dst_ip=alert.dst_ip,
                    src_port=alert.src_port,
                    dst_port=alert.dst_port,
                    protocol=alert.protocol,
                    threat_class=alert.threat_class,
                    severity=alert.severity,
                    confidence=alert.confidence,
                    evidence_level_summary_json=alert.evidence_level_summary.model_dump_json(),
                    detector=alert.detector,
                    model_version=alert.model_version,
                    explanation=alert.explanation,
                    recommended_steps_json=json.dumps(alert.recommended_steps),
                    visibility_notes_json=json.dumps(alert.visibility_notes),
                    detection_latency_ms=alert.detection_latency_ms,
                    data_origin=alert.data_origin,
                    first_evidence_ts=alert.first_evidence_ts,
                    last_evidence_ts=alert.last_evidence_ts,
                    confidence_breakdown_json=json.dumps(alert.confidence_breakdown),
                )
                for ev in alert.evidence:
                    row.evidence_items.append(
                        EvidenceRow(
                            feature=ev.feature,
                            value_json=json.dumps(ev.value),
                            threshold_json=json.dumps(ev.threshold),
                            description=ev.description,
                            evidence_level=ev.evidence_level,
                        )
                    )
                db.add(row)
            else:
                row.timestamp = _as_utc(alert.timestamp)
                row.flow_id = alert.flow_id
                row.flow_ids_json = json.dumps(alert.flow_ids)
                row.severity = alert.severity
                row.confidence = alert.confidence
                row.evidence_level_summary_json = alert.evidence_level_summary.model_dump_json()
                row.explanation = alert.explanation
                row.visibility_notes_json = json.dumps(alert.visibility_notes)
                row.detection_latency_ms = alert.detection_latency_ms
                row.first_evidence_ts = alert.first_evidence_ts
                row.last_evidence_ts = alert.last_evidence_ts
                row.confidence_breakdown_json = json.dumps(alert.confidence_breakdown)
                row.evidence_items.clear()
                for ev in alert.evidence:
                    row.evidence_items.append(
                        EvidenceRow(
                            feature=ev.feature,
                            value_json=json.dumps(ev.value),
                            threshold_json=json.dumps(ev.threshold),
                            description=ev.description,
                            evidence_level=ev.evidence_level,
                        )
                    )
            db.commit()

    def get_alert(self, alert_id: str) -> Alert | None:
        with self._session_factory() as db:
            row = db.get(AlertRow, alert_id)
            if row is None:
                return None
            return self._row_to_alert(row)

    def list_alerts(
        self,
        *,
        session_id: str | None = None,
        threat_class: ThreatClass | None = None,
        severity: Severity | None = None,
        min_confidence: float | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        ip: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[Alert], int]:
        with self._session_factory() as db:
            stmt = select(AlertRow)
            count_stmt = select(func.count(AlertRow.alert_id))

            conditions = []
            if session_id is not None:
                conditions.append(AlertRow.session_id == session_id)
            if threat_class is not None:
                conditions.append(AlertRow.threat_class == threat_class)
            if severity is not None:
                conditions.append(AlertRow.severity == severity)
            if min_confidence is not None:
                conditions.append(AlertRow.confidence >= min_confidence)
            if start_time is not None:
                conditions.append(AlertRow.timestamp >= _as_utc(start_time))
            if end_time is not None:
                conditions.append(AlertRow.timestamp <= _as_utc(end_time))
            if ip is not None:
                conditions.append(or_(AlertRow.src_ip == ip, AlertRow.dst_ip == ip))

            if conditions:
                stmt = stmt.where(*conditions)
                count_stmt = count_stmt.where(*conditions)

            total = int(db.scalar(count_stmt) or 0)
            rows = db.scalars(
                stmt.order_by(AlertRow.timestamp.desc()).limit(limit).offset(offset)
            ).all()
            return [self._row_to_alert(r) for r in rows], total

    def upsert_flows(self, session_id: str, flows: list[FlowSummaryItem]) -> None:
        if not flows:
            return
        with self._session_factory() as db:
            flow_ids = [f.flow_id for f in flows]
            existing_rows = db.scalars(
                select(FlowSummaryRow).where(
                    FlowSummaryRow.session_id == session_id,
                    FlowSummaryRow.flow_id.in_(flow_ids),
                )
            ).all()
            by_id = {row.flow_id: row for row in existing_rows}

            for item in flows:
                row = by_id.get(item.flow_id)
                if row is None:
                    db.add(
                        FlowSummaryRow(
                            session_id=session_id,
                            flow_id=item.flow_id,
                            src_ip=item.src_ip,
                            src_port=item.src_port,
                            dst_ip=item.dst_ip,
                            dst_port=item.dst_port,
                            protocol=item.protocol,
                            packets=item.packets,
                            bytes=item.bytes,
                            first_ts=item.first_ts,
                            last_ts=item.last_ts,
                            reverse_seen=item.reverse_seen,
                            tcp_flags_json=json.dumps(item.tcp_flags),
                            iat_mean=item.iat_mean,
                            iat_stddev=item.iat_stddev,
                            updated_at=_as_utc(item.updated_at),
                        )
                    )
                else:
                    row.packets = item.packets
                    row.bytes = item.bytes
                    row.last_ts = item.last_ts
                    row.reverse_seen = item.reverse_seen
                    row.tcp_flags_json = json.dumps(item.tcp_flags)
                    row.iat_mean = item.iat_mean
                    row.iat_stddev = item.iat_stddev
                    row.updated_at = _as_utc(item.updated_at)
            db.commit()

    def list_flows(
        self,
        *,
        session_id: str | None = None,
        ip: str | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        protocol: str | None = None,
        port: int | None = None,
        reverse_seen: bool | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[FlowSummaryItem], int]:
        with self._session_factory() as db:
            stmt = select(FlowSummaryRow)
            count_stmt = select(func.count(FlowSummaryRow.id))

            conditions = []
            if session_id is not None:
                conditions.append(FlowSummaryRow.session_id == session_id)
            if ip is not None:
                conditions.append(or_(FlowSummaryRow.src_ip == ip, FlowSummaryRow.dst_ip == ip))
            if src_ip is not None:
                conditions.append(FlowSummaryRow.src_ip == src_ip)
            if dst_ip is not None:
                conditions.append(FlowSummaryRow.dst_ip == dst_ip)
            if protocol is not None:
                conditions.append(FlowSummaryRow.protocol == protocol.upper())
            if port is not None:
                conditions.append(
                    or_(FlowSummaryRow.src_port == port, FlowSummaryRow.dst_port == port)
                )
            if reverse_seen is not None:
                conditions.append(FlowSummaryRow.reverse_seen == reverse_seen)

            if conditions:
                stmt = stmt.where(*conditions)
                count_stmt = count_stmt.where(*conditions)

            total = int(db.scalar(count_stmt) or 0)
            rows = db.scalars(
                stmt.order_by(FlowSummaryRow.bytes.desc(), FlowSummaryRow.id.asc())
                .limit(limit)
                .offset(offset)
            ).all()
            return [self._row_to_flow(r) for r in rows], total

    def add_metrics_snapshot(self, snapshot: MetricsSnapshotSchema) -> None:
        if snapshot.session_id is None:
            return
        with self._session_factory() as db:
            db.add(
                MetricsSnapshotRow(
                    session_id=snapshot.session_id,
                    timestamp=_as_utc(snapshot.timestamp),
                    queue_depth=snapshot.queue_depth,
                    queue_maxsize=snapshot.queue_maxsize,
                    dropped_packets=snapshot.dropped_packets,
                    backpressure_events=snapshot.backpressure_events,
                    packets_per_sec=snapshot.packets_per_sec,
                    flows_per_sec=snapshot.flows_per_sec,
                    latency_p50_ms=snapshot.latency_p50_ms,
                    latency_p95_ms=snapshot.latency_p95_ms,
                    latency_p99_ms=snapshot.latency_p99_ms,
                    memory_rss_mb=snapshot.memory_rss_mb,
                    flows_active=snapshot.flows_active,
                    flows_evicted=snapshot.flows_evicted,
                    stage_delay_ms_last=snapshot.stage_delay_ms_last,
                )
            )
            db.commit()

    def list_metrics_snapshots(
        self, *, session_id: str | None = None, limit: int = 100
    ) -> list[MetricsSnapshotSchema]:
        with self._session_factory() as db:
            stmt = select(MetricsSnapshotRow)
            if session_id is not None:
                stmt = stmt.where(MetricsSnapshotRow.session_id == session_id)
            rows = db.scalars(
                stmt.order_by(MetricsSnapshotRow.timestamp.desc()).limit(limit)
            ).all()
            return [self._row_to_metrics(r) for r in reversed(rows)]

    def add_config_snapshot(self, session_id: str, config: dict[str, Any]) -> None:
        with self._session_factory() as db:
            db.add(
                ConfigSnapshotRow(
                    session_id=session_id,
                    timestamp=datetime.now(timezone.utc),
                    config_json=json.dumps(config, default=str),
                )
            )
            db.commit()

    def get_latest_config_snapshot(self, session_id: str) -> dict[str, Any]:
        with self._session_factory() as db:
            row = db.scalar(
                select(ConfigSnapshotRow)
                .where(ConfigSnapshotRow.session_id == session_id)
                .order_by(ConfigSnapshotRow.id.desc())
                .limit(1)
            )
            if row is None:
                return {}
            return cast(dict[str, Any], json.loads(row.config_json))

    def get_stats_aggregates(
        self, *, session_id: str | None = None
    ) -> tuple[dict[str, int], dict[str, int], dict[str, int], list[TopTalker], int, int]:
        """Compute protocol mix, severity/threat distributions, top talkers, flow/alert totals."""
        with self._session_factory() as db:
            flow_cond = (
                [FlowSummaryRow.session_id == session_id] if session_id is not None else []
            )
            alert_cond = [AlertRow.session_id == session_id] if session_id is not None else []

            proto_rows = db.execute(
                select(FlowSummaryRow.protocol, func.sum(FlowSummaryRow.packets))
                .where(*flow_cond)
                .group_by(FlowSummaryRow.protocol)
            ).all()
            protocol_mix = {str(p): int(c or 0) for p, c in proto_rows}

            sev_rows = db.execute(
                select(AlertRow.severity, func.count(AlertRow.alert_id))
                .where(*alert_cond)
                .group_by(AlertRow.severity)
            ).all()
            severity_dist = {str(s): int(c or 0) for s, c in sev_rows}

            cls_rows = db.execute(
                select(AlertRow.threat_class, func.count(AlertRow.alert_id))
                .where(*alert_cond)
                .group_by(AlertRow.threat_class)
            ).all()
            threat_dist = {str(t): int(c or 0) for t, c in cls_rows}

            talker_rows = db.execute(
                select(
                    FlowSummaryRow.src_ip,
                    func.sum(FlowSummaryRow.packets).label("pkts"),
                    func.sum(FlowSummaryRow.bytes).label("b"),
                )
                .where(*flow_cond)
                .group_by(FlowSummaryRow.src_ip)
                .order_by(func.sum(FlowSummaryRow.bytes).desc())
                .limit(10)
            ).all()
            top_talkers = [
                TopTalker(ip=str(ip), packets=int(pkts or 0), bytes=int(b or 0))
                for ip, pkts, b in talker_rows
            ]

            flows_total = int(
                db.scalar(select(func.count(FlowSummaryRow.id)).where(*flow_cond)) or 0
            )
            alerts_total = int(
                db.scalar(select(func.count(AlertRow.alert_id)).where(*alert_cond)) or 0
            )
            return (
                protocol_mix,
                severity_dist,
                threat_dist,
                top_talkers,
                flows_total,
                alerts_total,
            )

    def enforce_retention(
        self,
        *,
        max_sessions: int,
        max_alerts: int,
        max_flows: int,
        max_metrics: int,
    ) -> dict[str, int]:
        """Delete oldest records beyond configured retention bounds."""
        deleted = {"sessions": 0, "alerts": 0, "flows": 0, "metrics": 0}
        with self._session_factory() as db:
            # 1) Prune oldest sessions beyond max_sessions (never delete active running/paused)
            sess_ids = db.scalars(
                select(SessionRow.session_id)
                .where(SessionRow.status.notin_(["running", "paused", "queued"]))
                .order_by(SessionRow.created_at.desc())
                .offset(max_sessions)
            ).all()
            if sess_ids:
                res = cast(
                    CursorResult[Any],
                    db.execute(delete(SessionRow).where(SessionRow.session_id.in_(sess_ids))),
                )
                deleted["sessions"] = int(res.rowcount or 0)

            # 2) Prune oldest alerts beyond max_alerts
            old_alert_ids = db.scalars(
                select(AlertRow.alert_id).order_by(AlertRow.timestamp.desc()).offset(max_alerts)
            ).all()
            if old_alert_ids:
                res = cast(
                    CursorResult[Any],
                    db.execute(delete(AlertRow).where(AlertRow.alert_id.in_(old_alert_ids))),
                )
                deleted["alerts"] = int(res.rowcount or 0)

            # 3) Prune oldest flows beyond max_flows
            old_flow_ids = db.scalars(
                select(FlowSummaryRow.id)
                .order_by(FlowSummaryRow.updated_at.desc(), FlowSummaryRow.id.desc())
                .offset(max_flows)
            ).all()
            if old_flow_ids:
                res = cast(
                    CursorResult[Any],
                    db.execute(delete(FlowSummaryRow).where(FlowSummaryRow.id.in_(old_flow_ids))),
                )
                deleted["flows"] = int(res.rowcount or 0)

            # 4) Prune oldest metrics snapshots beyond max_metrics
            old_metric_ids = db.scalars(
                select(MetricsSnapshotRow.id)
                .order_by(MetricsSnapshotRow.timestamp.desc(), MetricsSnapshotRow.id.desc())
                .offset(max_metrics)
            ).all()
            if old_metric_ids:
                res = cast(
                    CursorResult[Any],
                    db.execute(
                        delete(MetricsSnapshotRow).where(MetricsSnapshotRow.id.in_(old_metric_ids))
                    ),
                )
                deleted["metrics"] = int(res.rowcount or 0)

            db.commit()
        return deleted

    @staticmethod
    def _row_to_session(row: SessionRow) -> SessionRecord:
        return SessionRecord(
            session_id=row.session_id,
            status=cast(SessionStatus, row.status),
            source_type=cast(SourceType, row.source_type),
            source_path=row.source_path,
            filename=row.filename,
            speed=cast(ReplaySpeedStr, row.speed),
            data_origin=cast(DataOrigin, row.data_origin),
            created_at=_as_utc(row.created_at),
            started_at=_as_utc(row.started_at) if row.started_at else None,
            completed_at=_as_utc(row.completed_at) if row.completed_at else None,
            error=row.error,
            packets_parsed=row.packets_parsed,
            packets_processed=row.packets_processed,
            packets_skipped=row.packets_skipped,
            packets_malformed=row.packets_malformed,
            bytes_total=row.bytes_total,
            flows_count=row.flows_count,
            alerts_count=row.alerts_count,
        )

    @staticmethod
    def _row_to_alert(row: AlertRow) -> Alert:
        evidence = [
            EvidenceItem(
                feature=ev.feature,
                value=json.loads(ev.value_json),
                threshold=json.loads(ev.threshold_json),
                description=ev.description,
                evidence_level=cast(EvidenceLevel, ev.evidence_level),
            )
            for ev in row.evidence_items
        ]
        summary = EvidenceLevelSummary.model_validate_json(row.evidence_level_summary_json)
        return Alert(
            alert_id=row.alert_id,
            timestamp=_as_utc(row.timestamp),
            flow_id=row.flow_id,
            flow_ids=json.loads(row.flow_ids_json),
            src_ip=row.src_ip,
            dst_ip=row.dst_ip,
            src_port=row.src_port,
            dst_port=row.dst_port,
            protocol=row.protocol,
            threat_class=cast(ThreatClass, row.threat_class),
            severity=cast(Severity, row.severity),
            confidence=row.confidence,
            evidence_level_summary=summary,
            detector=row.detector,
            model_version=row.model_version,
            evidence=evidence,
            explanation=row.explanation,
            recommended_steps=json.loads(row.recommended_steps_json),
            visibility_notes=json.loads(row.visibility_notes_json),
            detection_latency_ms=row.detection_latency_ms,
            data_origin=cast(DataOrigin, row.data_origin),
            session_id=row.session_id,
            first_evidence_ts=row.first_evidence_ts,
            last_evidence_ts=row.last_evidence_ts,
            confidence_breakdown=json.loads(row.confidence_breakdown_json),
        )

    @staticmethod
    def _row_to_flow(row: FlowSummaryRow) -> FlowSummaryItem:
        return FlowSummaryItem(
            session_id=row.session_id,
            flow_id=row.flow_id,
            src_ip=row.src_ip,
            src_port=row.src_port,
            dst_ip=row.dst_ip,
            dst_port=row.dst_port,
            protocol=row.protocol,
            packets=row.packets,
            bytes=row.bytes,
            first_ts=row.first_ts,
            last_ts=row.last_ts,
            reverse_seen=row.reverse_seen,
            tcp_flags=json.loads(row.tcp_flags_json),
            iat_mean=row.iat_mean,
            iat_stddev=row.iat_stddev,
            updated_at=_as_utc(row.updated_at),
        )

    @staticmethod
    def _row_to_metrics(row: MetricsSnapshotRow) -> MetricsSnapshotSchema:
        return MetricsSnapshotSchema(
            session_id=row.session_id,
            timestamp=_as_utc(row.timestamp),
            queue_depth=row.queue_depth,
            queue_maxsize=row.queue_maxsize,
            dropped_packets=row.dropped_packets,
            backpressure_events=row.backpressure_events,
            packets_per_sec=row.packets_per_sec,
            flows_per_sec=row.flows_per_sec,
            latency_p50_ms=row.latency_p50_ms,
            latency_p95_ms=row.latency_p95_ms,
            latency_p99_ms=row.latency_p99_ms,
            memory_rss_mb=row.memory_rss_mb,
            flows_active=row.flows_active,
            flows_evicted=row.flows_evicted,
            stage_delay_ms_last=row.stage_delay_ms_last,
        )
