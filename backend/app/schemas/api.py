"""Pydantic v2 schemas for sessions, flows, stats, metrics, and JSON reports."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.alert import Alert, DataOrigin

SessionStatus = Literal["queued", "running", "paused", "completed", "stopped", "failed"]
ReplaySpeedStr = Literal["1x", "10x", "max"]
SourceType = Literal["upload", "sample"]


class SessionCreateRequest(BaseModel):
    """JSON body payload for starting a replay session from a sample file."""

    sample_name: str = Field(min_length=1)
    speed: ReplaySpeedStr = "max"
    data_origin: DataOrigin | None = None


class SessionRecord(BaseModel):
    """Persisted and live status metadata for an analysis session."""

    session_id: str = Field(min_length=1)
    status: SessionStatus
    source_type: SourceType
    source_path: str
    filename: str
    speed: ReplaySpeedStr
    data_origin: DataOrigin
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error: str | None = None
    packets_parsed: int = Field(default=0, ge=0)
    packets_processed: int = Field(default=0, ge=0)
    packets_skipped: int = Field(default=0, ge=0)
    packets_malformed: int = Field(default=0, ge=0)
    bytes_total: int = Field(default=0, ge=0)
    flows_count: int = Field(default=0, ge=0)
    alerts_count: int = Field(default=0, ge=0)


class PaginatedAlerts(BaseModel):
    """Paginated alert query result."""

    items: list[Alert]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)


class FlowSummaryItem(BaseModel):
    """Aggregated directional flow record stored in flows_summary."""

    session_id: str
    flow_id: str
    src_ip: str
    src_port: int = Field(ge=0, le=65535)
    dst_ip: str
    dst_port: int = Field(ge=0, le=65535)
    protocol: str
    packets: int = Field(ge=0)
    bytes: int = Field(ge=0)
    first_ts: float
    last_ts: float
    reverse_seen: bool
    tcp_flags: dict[str, int] = Field(default_factory=dict)
    iat_mean: float = 0.0
    iat_stddev: float = 0.0
    updated_at: datetime


class PaginatedFlows(BaseModel):
    """Paginated flow summary query result."""

    items: list[FlowSummaryItem]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)


class TopTalker(BaseModel):
    """Top source IP traffic summary."""

    ip: str
    packets: int = Field(ge=0)
    bytes: int = Field(ge=0)


class TrafficPoint(BaseModel):
    """Time-series throughput point for dashboard charts."""

    ts: float
    pps: float = Field(ge=0.0)
    bps: float = Field(ge=0.0)
    packets: int = Field(ge=0)


class StatsResponse(BaseModel):
    """Aggregated traffic and detection statistics."""

    session_id: str | None = None
    data_origin: DataOrigin | None = None
    packets_parsed: int = Field(default=0, ge=0)
    packets_processed: int = Field(default=0, ge=0)
    bytes_total: int = Field(default=0, ge=0)
    flows_count: int = Field(default=0, ge=0)
    alerts_count: int = Field(default=0, ge=0)
    pps: float = Field(default=0.0, ge=0.0)
    bps: float = Field(default=0.0, ge=0.0)
    protocol_mix: dict[str, int] = Field(default_factory=dict)
    severity_distribution: dict[str, int] = Field(default_factory=dict)
    threat_class_distribution: dict[str, int] = Field(default_factory=dict)
    top_talkers: list[TopTalker] = Field(default_factory=list)
    timeseries: list[TrafficPoint] = Field(default_factory=list)


class MetricsSnapshotSchema(BaseModel):
    """Pipeline health and bounded-latency metrics snapshot."""

    session_id: str | None = None
    timestamp: datetime
    queue_depth: int = Field(default=0, ge=0)
    queue_maxsize: int = Field(default=10000, ge=1)
    dropped_packets: int = Field(default=0, ge=0)
    backpressure_events: int = Field(default=0, ge=0)
    packets_per_sec: float = Field(default=0.0, ge=0.0)
    flows_per_sec: float = Field(default=0.0, ge=0.0)
    latency_p50_ms: float = Field(default=0.0, ge=0.0)
    latency_p95_ms: float = Field(default=0.0, ge=0.0)
    latency_p99_ms: float = Field(default=0.0, ge=0.0)
    memory_rss_mb: float = Field(default=0.0, ge=0.0)
    flows_active: int = Field(default=0, ge=0)
    flows_evicted: int = Field(default=0, ge=0)
    stage_delay_ms_last: float = Field(default=0.0, ge=0.0)


class MetricsResponse(BaseModel):
    """Current pipeline metrics and recent historical snapshots."""

    current: MetricsSnapshotSchema
    snapshots: list[MetricsSnapshotSchema] = Field(default_factory=list)


class SampleInfo(BaseModel):
    """Available sample capture file in data/samples."""

    name: str
    size_bytes: int = Field(ge=0)
    has_manifest: bool = False
    data_origin: DataOrigin = "SYNTHETIC"
    expected_threat_classes: list[str] = Field(default_factory=list)


class SessionJsonReport(BaseModel):
    """JSON session report exported at GET /api/reports/{session}.json."""

    report_version: str = "1.0"
    generated_at: datetime
    passive_only: bool = True
    session: SessionRecord
    stats: StatsResponse
    metrics: MetricsSnapshotSchema
    alerts: list[Alert]
    summary_notes: list[str] = Field(default_factory=list)
    config_snapshot: dict[str, Any] = Field(default_factory=dict)
