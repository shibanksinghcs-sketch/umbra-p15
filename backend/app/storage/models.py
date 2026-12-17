"""SQLAlchemy 2.0 ORM models for UMBRA persistence."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Base class for all UMBRA ORM tables."""


class SessionRow(Base):
    """Persisted capture/replay session record."""

    __tablename__ = "sessions"

    session_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source_path: Mapped[str] = mapped_column(Text, nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    speed: Mapped[str] = mapped_column(String(16), nullable=False)
    data_origin: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    packets_parsed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    packets_processed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    packets_skipped: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    packets_malformed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    bytes_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    flows_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    alerts_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class AlertRow(Base):
    """Persisted standardized Alert record."""

    __tablename__ = "alerts"
    __table_args__ = (
        Index("ix_alerts_timestamp", "timestamp"),
        Index("ix_alerts_threat_class", "threat_class"),
        Index("ix_alerts_severity", "severity"),
        Index("ix_alerts_src_ip", "src_ip"),
        Index("ix_alerts_session_id", "session_id"),
    )

    alert_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("sessions.session_id", ondelete="CASCADE"), nullable=False
    )
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    flow_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    flow_ids_json: Mapped[str] = mapped_column(Text, nullable=False)
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False)
    threat_class: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    evidence_level_summary_json: Mapped[str] = mapped_column(Text, nullable=False)
    detector: Mapped[str] = mapped_column(String(64), nullable=False)
    model_version: Mapped[str] = mapped_column(String(64), nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_steps_json: Mapped[str] = mapped_column(Text, nullable=False)
    visibility_notes_json: Mapped[str] = mapped_column(Text, nullable=False)
    detection_latency_ms: Mapped[float] = mapped_column(Float, nullable=False)
    data_origin: Mapped[str] = mapped_column(String(32), nullable=False)
    first_evidence_ts: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_evidence_ts: Mapped[float | None] = mapped_column(Float, nullable=True)
    confidence_breakdown_json: Mapped[str] = mapped_column(Text, nullable=False)

    evidence_items: Mapped[list[EvidenceRow]] = relationship(
        back_populates="alert",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class EvidenceRow(Base):
    """Supporting evidence feature item linked to an AlertRow."""

    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("alerts.alert_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    feature: Mapped[str] = mapped_column(String(128), nullable=False)
    value_json: Mapped[str] = mapped_column(Text, nullable=False)
    threshold_json: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_level: Mapped[str] = mapped_column(String(32), nullable=False)

    alert: Mapped[AlertRow] = relationship(back_populates="evidence_items")


class FlowSummaryRow(Base):
    """Aggregated directional flow summary (never one row per packet)."""

    __tablename__ = "flows_summary"
    __table_args__ = (
        UniqueConstraint("session_id", "flow_id", name="uq_flows_summary_session_flow"),
        Index("ix_flows_summary_src_ip", "src_ip"),
        Index("ix_flows_summary_dst_ip", "dst_ip"),
        Index("ix_flows_summary_updated_at", "updated_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("sessions.session_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    flow_id: Mapped[str] = mapped_column(String(64), nullable=False)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    src_port: Mapped[int] = mapped_column(Integer, nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    dst_port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False)
    packets: Mapped[int] = mapped_column(Integer, nullable=False)
    bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    first_ts: Mapped[float] = mapped_column(Float, nullable=False)
    last_ts: Mapped[float] = mapped_column(Float, nullable=False)
    reverse_seen: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    tcp_flags_json: Mapped[str] = mapped_column(Text, nullable=False)
    iat_mean: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    iat_stddev: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class MetricsSnapshotRow(Base):
    """Periodic pipeline telemetry snapshot."""

    __tablename__ = "metrics_snapshots"
    __table_args__ = (
        Index("ix_metrics_snapshots_timestamp", "timestamp"),
        Index("ix_metrics_snapshots_session_id", "session_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("sessions.session_id", ondelete="CASCADE"), nullable=False
    )
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    queue_depth: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    queue_maxsize: Mapped[int] = mapped_column(Integer, nullable=False, default=10000)
    dropped_packets: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    backpressure_events: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    packets_per_sec: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    flows_per_sec: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    latency_p50_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    latency_p95_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    latency_p99_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    memory_rss_mb: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    flows_active: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    flows_evicted: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    stage_delay_ms_last: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)


class ConfigSnapshotRow(Base):
    """Configuration snapshot recorded at session creation."""

    __tablename__ = "config_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("sessions.session_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    config_json: Mapped[str] = mapped_column(Text, nullable=False)
