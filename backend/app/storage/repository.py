"""Abstract repository interface for UMBRA persistence."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Protocol, runtime_checkable

from app.schemas.alert import Alert, Severity, ThreatClass
from app.schemas.api import (
    FlowSummaryItem,
    MetricsSnapshotSchema,
    SessionRecord,
    TopTalker,
)


@runtime_checkable
class StorageRepository(Protocol):
    """Swappable persistence boundary separating domain logic from SQLite/SQLAlchemy."""

    def init_db(self) -> None: ...

    def close(self) -> None: ...

    def create_session(self, record: SessionRecord) -> SessionRecord: ...

    def update_session(self, record: SessionRecord) -> SessionRecord: ...

    def get_session(self, session_id: str) -> SessionRecord | None: ...

    def list_sessions(self, *, limit: int = 50, offset: int = 0) -> list[SessionRecord]: ...

    def upsert_alert(self, alert: Alert) -> None: ...

    def get_alert(self, alert_id: str) -> Alert | None: ...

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
    ) -> tuple[list[Alert], int]: ...

    def upsert_flows(self, session_id: str, flows: list[FlowSummaryItem]) -> None: ...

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
    ) -> tuple[list[FlowSummaryItem], int]: ...

    def add_metrics_snapshot(self, snapshot: MetricsSnapshotSchema) -> None: ...

    def list_metrics_snapshots(
        self, *, session_id: str | None = None, limit: int = 100
    ) -> list[MetricsSnapshotSchema]: ...

    def add_config_snapshot(self, session_id: str, config: dict[str, Any]) -> None: ...

    def get_latest_config_snapshot(self, session_id: str) -> dict[str, Any]: ...

    def get_stats_aggregates(
        self, *, session_id: str | None = None
    ) -> tuple[dict[str, int], dict[str, int], dict[str, int], list[TopTalker], int, int]: ...

    def enforce_retention(
        self,
        *,
        max_sessions: int,
        max_alerts: int,
        max_flows: int,
        max_metrics: int,
    ) -> dict[str, int]: ...
