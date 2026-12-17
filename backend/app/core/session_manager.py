"""Background session runner connecting StreamingPipeline, Detectors, Storage, and WS."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import psutil

from app.alerts.aggregator import AlertAggregator
from app.api.ws import WebSocketHub
from app.core.config import Settings
from app.core.logging import get_logger
from app.detectors.base import DetectorContext
from app.detectors.registry import build_default_registry
from app.flows.table import FlowRecord, FlowTable
from app.ingest.base import InvalidCaptureError
from app.ingest.pcap_source import PcapReplaySource
from app.ingest.pipeline import StreamingPipeline
from app.schemas.alert import Alert, DataOrigin
from app.schemas.api import (
    FlowSummaryItem,
    MetricsResponse,
    MetricsSnapshotSchema,
    ReplaySpeedStr,
    SampleInfo,
    SessionJsonReport,
    SessionRecord,
    SourceType,
    StatsResponse,
    TopTalker,
    TrafficPoint,
)
from app.schemas.packet import ParsedPacket
from app.storage.repository import StorageRepository
from app.windows.manager import WindowManager

logger = get_logger("umbra.session_manager")


@dataclass
class _SessionRuntime:
    """In-memory runtime state for a session managed by SessionManager."""

    record: SessionRecord
    source: PcapReplaySource
    flow_table: FlowTable
    window_manager: WindowManager
    aggregator: AlertAggregator
    pipeline: StreamingPipeline
    start_mono: float
    end_mono: float | None = None
    pause_started_mono: float | None = None
    paused_total_sec: float = 0.0
    task: asyncio.Task[None] | None = None
    monitor_task: asyncio.Task[None] | None = None
    emit_tasks: set[asyncio.Task[None]] = field(default_factory=set)
    db_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    bytes_total: int = 0
    protocol_counts: Counter[str] = field(default_factory=Counter)
    ip_stats: dict[str, list[int]] = field(default_factory=dict)
    ts_buckets: OrderedDict[int, list[int]] = field(default_factory=OrderedDict)
    latencies_ms: deque[float] = field(default_factory=lambda: deque(maxlen=5000))
    dirty_flows: OrderedDict[str, FlowRecord] = field(default_factory=OrderedDict)
    pending_alerts: list[tuple[Alert, bool]] = field(default_factory=list)


class SessionNotFoundError(KeyError):
    """Raised when a requested session_id does not exist."""


class InvalidSessionStateError(RuntimeError):
    """Raised when a control action is invalid for the session's current state."""


class SessionManager:
    """Manage passive streaming analysis sessions, metrics, stats, and JSON reports."""

    def __init__(
        self,
        *,
        settings: Settings,
        repo: StorageRepository,
        ws_hub: WebSocketHub,
    ) -> None:
        self.settings = settings
        self.repo = repo
        self.ws_hub = ws_hub
        self._runtimes: dict[str, _SessionRuntime] = {}
        self._latest_session_id: str | None = None
        self._process = psutil.Process()

    def list_samples(self) -> list[SampleInfo]:
        """List valid .pcap/.pcapng files in configured samples directory."""
        samples_dir = self.settings.samples_dir
        if not samples_dir.is_dir():
            return []
        items: list[SampleInfo] = []
        for path in sorted(samples_dir.iterdir()):
            if not path.is_file() or path.suffix.lower() not in (".pcap", ".pcapng"):
                continue
            manifest_path = path.with_suffix(".manifest.json")
            has_manifest = manifest_path.is_file()
            data_origin: DataOrigin = "SYNTHETIC"
            expected: list[str] = []
            if has_manifest:
                try:
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    raw_origin = manifest.get("data_origin", "SYNTHETIC")
                    if raw_origin in ("REAL_CAPTURE", "SYNTHETIC", "LIVE"):
                        data_origin = raw_origin
                    expected = [str(c) for c in manifest.get("expected_threat_classes", [])]
                except Exception:
                    pass
            items.append(
                SampleInfo(
                    name=path.name,
                    size_bytes=path.stat().st_size,
                    has_manifest=has_manifest,
                    data_origin=data_origin,
                    expected_threat_classes=expected,
                )
            )
        return items

    def resolve_sample_path(self, sample_name: str) -> tuple[Path, DataOrigin]:
        """Resolve a sample filename strictly within settings.samples_dir."""
        if not sample_name or Path(sample_name).name != sample_name:
            raise ValueError("Invalid sample_name")
        samples_dir = self.settings.samples_dir.resolve()
        candidate = (samples_dir / sample_name).resolve()
        if candidate.parent != samples_dir or not candidate.is_file():
            raise FileNotFoundError(f"Sample file not found: {sample_name}")
        if candidate.suffix.lower() not in (".pcap", ".pcapng"):
            raise ValueError("Unsupported sample file extension")

        data_origin: DataOrigin = "SYNTHETIC"
        manifest_path = candidate.with_suffix(".manifest.json")
        if manifest_path.is_file():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                raw_origin = manifest.get("data_origin", "SYNTHETIC")
                if raw_origin in ("REAL_CAPTURE", "SYNTHETIC", "LIVE"):
                    data_origin = raw_origin
            except Exception:
                pass
        return candidate, data_origin

    async def start_session(
        self,
        *,
        file_path: Path,
        filename: str,
        source_type: SourceType,
        speed: ReplaySpeedStr = "max",
        data_origin: DataOrigin = "REAL_CAPTURE",
    ) -> SessionRecord:
        """Create and launch a background streaming replay session."""
        session_id = f"ses-{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc)

        record = SessionRecord(
            session_id=session_id,
            status="running",
            source_type=source_type,
            source_path=str(file_path),
            filename=filename,
            speed=speed,
            data_origin=data_origin,
            created_at=now,
            started_at=now,
        )
        self.repo.create_session(record)
        self.repo.add_config_snapshot(
            session_id,
            {
                "detectors_enabled": list(self.settings.detectors_enabled),
                "queue_maxsize": self.settings.queue_maxsize,
                "flow_idle_timeout": self.settings.flow_idle_timeout,
                "flow_active_timeout": self.settings.flow_active_timeout,
                "max_flows": self.settings.max_flows,
                "speed": speed,
                "data_origin": data_origin,
            },
        )

        source = PcapReplaySource(file_path, speed=speed)
        flow_table = FlowTable(
            idle_timeout=self.settings.flow_idle_timeout,
            active_timeout=self.settings.flow_active_timeout,
            max_flows=self.settings.max_flows,
        )
        window_manager = WindowManager()
        ctx = DetectorContext(
            session_id=session_id,
            data_origin=data_origin,
            replay_speed=speed,
        )
        registry = build_default_registry(self.settings, ctx=ctx)
        aggregator = AlertAggregator()

        runtime = _SessionRuntime(
            record=record,
            source=source,
            flow_table=flow_table,
            window_manager=window_manager,
            aggregator=aggregator,
            pipeline=StreamingPipeline(
                source,
                flow_table=flow_table,
                queue_maxsize=self.settings.queue_maxsize,
                drop_on_full=False,
            ),
            start_mono=time.monotonic(),
        )

        loop = asyncio.get_running_loop()

        def _on_flow(pkt: ParsedPacket, flow: FlowRecord) -> None:
            runtime.bytes_total += pkt.length
            runtime.protocol_counts[pkt.proto] += 1

            if len(runtime.ip_stats) < 4096 or pkt.src_ip in runtime.ip_stats:
                entry = runtime.ip_stats.get(pkt.src_ip)
                if entry is None:
                    runtime.ip_stats[pkt.src_ip] = [1, pkt.length]
                else:
                    entry[0] += 1
                    entry[1] += pkt.length

            bucket_sec = int(pkt.ts)
            ts_entry = runtime.ts_buckets.get(bucket_sec)
            if ts_entry is None:
                if len(runtime.ts_buckets) >= 300:
                    runtime.ts_buckets.popitem(last=False)
                runtime.ts_buckets[bucket_sec] = [1, pkt.length]
            else:
                ts_entry[0] += 1
                ts_entry[1] += pkt.length

            if len(runtime.dirty_flows) >= 5000 and flow.flow_id not in runtime.dirty_flows:
                runtime.dirty_flows.popitem(last=False)
            runtime.dirty_flows[flow.flow_id] = flow

            for win in runtime.window_manager.update(pkt, flow):
                raw_alerts = registry.evaluate(win)
                self._handle_raw_alerts(runtime, raw_alerts, loop)

        runtime.pipeline.on_flow = _on_flow
        self._runtimes[session_id] = runtime
        self._latest_session_id = session_id

        runtime.monitor_task = asyncio.create_task(self._monitor_loop(runtime))
        runtime.task = asyncio.create_task(self._run_session(runtime, registry))
        logger.info(
            "Session started",
            extra={
                "session_id": session_id,
                "source_type": source_type,
                "speed": speed,
                "data_origin": data_origin,
            },
        )
        return record

    def _handle_raw_alerts(
        self,
        runtime: _SessionRuntime,
        raw_alerts: list[Alert],
        loop: asyncio.AbstractEventLoop,
    ) -> None:
        if not raw_alerts:
            return
        newly_emitted: list[Alert] = []
        to_persist: list[tuple[Alert, bool]] = []
        for raw in raw_alerts:
            emitted = runtime.aggregator.ingest_one(raw)
            if emitted is not None:
                runtime.latencies_ms.append(emitted.detection_latency_ms)
                newly_emitted.append(emitted)
                to_persist.append((emitted, True))
            else:
                # Also queue updated merged bucket alert for persistence
                merged = runtime.aggregator.get_bucket_alert(raw)
                if merged is not None:
                    to_persist.append((merged, False))

        if to_persist:
            runtime.pending_alerts.extend(to_persist)
            task = loop.create_task(self._flush_pending_alerts(runtime))
            runtime.emit_tasks.add(task)
            task.add_done_callback(runtime.emit_tasks.discard)

    async def _flush_pending_alerts(self, runtime: _SessionRuntime) -> None:
        async with runtime.db_lock:
            batch = list(runtime.pending_alerts)
            runtime.pending_alerts.clear()
            for alert, is_new in batch:
                self.repo.upsert_alert(alert)
                if is_new:
                    await self.ws_hub.broadcast_alert(alert)

    async def _flush_flows_and_metrics(self, runtime: _SessionRuntime) -> None:
        async with runtime.db_lock:
            if runtime.dirty_flows:
                now = datetime.now(timezone.utc)
                items = [
                    self._flow_to_summary(runtime.record.session_id, f, now)
                    for f in runtime.dirty_flows.values()
                ]
                runtime.dirty_flows.clear()
                self.repo.upsert_flows(runtime.record.session_id, items)

            snapshot = self._compute_metrics_snapshot(runtime)
            self.repo.add_metrics_snapshot(snapshot)
            self._sync_record_counts(runtime)
            self.repo.update_session(runtime.record)

    async def _monitor_loop(self, runtime: _SessionRuntime) -> None:
        try:
            while runtime.record.status in ("running", "paused"):
                await asyncio.sleep(0.5)
                if runtime.record.status not in ("running", "paused"):
                    break
                await self._flush_pending_alerts(runtime)
                await self._flush_flows_and_metrics(runtime)
                await self.ws_hub.broadcast_stats(
                    self.build_ws_stats_payload(runtime.record.session_id)
                )
        except asyncio.CancelledError:
            return

    async def _run_session(self, runtime: _SessionRuntime, registry: Any) -> None:
        try:
            await runtime.pipeline.run()
            # Flush final window unless stopped prematurely
            if not runtime.source.is_stopped:
                loop = asyncio.get_running_loop()
                for win in runtime.window_manager.flush():
                    raw_alerts = registry.evaluate(win)
                    self._handle_raw_alerts(runtime, raw_alerts, loop)

            if runtime.emit_tasks:
                await asyncio.gather(*list(runtime.emit_tasks), return_exceptions=True)

            await self._flush_pending_alerts(runtime)
            # Ensure all remaining active alerts in aggregator are persisted with latest merges
            async with runtime.db_lock:
                for alert in runtime.aggregator.active_alerts():
                    self.repo.upsert_alert(alert)
                now = datetime.now(timezone.utc)
                remaining_flows = list(runtime.flow_table.active_flows())
                for f in remaining_flows:
                    runtime.dirty_flows[f.flow_id] = f
                if runtime.dirty_flows:
                    items = [
                        self._flow_to_summary(runtime.record.session_id, f, now)
                        for f in runtime.dirty_flows.values()
                    ]
                    runtime.dirty_flows.clear()
                    self.repo.upsert_flows(runtime.record.session_id, items)

            runtime.end_mono = time.monotonic()
            self._sync_record_counts(runtime)
            runtime.record.status = "stopped" if runtime.source.is_stopped else "completed"
            runtime.record.completed_at = datetime.now(timezone.utc)
            self.repo.update_session(runtime.record)
            self.repo.add_metrics_snapshot(self._compute_metrics_snapshot(runtime))
            self.repo.enforce_retention(
                max_sessions=self.settings.retention_max_sessions,
                max_alerts=self.settings.retention_max_alerts,
                max_flows=self.settings.retention_max_flows,
                max_metrics=self.settings.retention_max_metrics,
            )
            await self.ws_hub.broadcast_stats(
                self.build_ws_stats_payload(runtime.record.session_id)
            )
            logger.info(
                "Session finished",
                extra={
                    "session_id": runtime.record.session_id,
                    "status": runtime.record.status,
                    "packets_processed": runtime.record.packets_processed,
                    "alerts_count": runtime.record.alerts_count,
                },
            )
        except InvalidCaptureError as exc:
            runtime.record.status = "failed"
            runtime.record.error = str(exc)
            runtime.record.completed_at = datetime.now(timezone.utc)
            self.repo.update_session(runtime.record)
            logger.warning(
                "Session failed due to invalid capture",
                extra={"session_id": runtime.record.session_id, "error": str(exc)},
            )
        except Exception as exc:
            runtime.record.status = "failed"
            runtime.record.error = str(exc)
            runtime.record.completed_at = datetime.now(timezone.utc)
            self.repo.update_session(runtime.record)
            logger.exception(
                "Session failed unexpectedly",
                extra={"session_id": runtime.record.session_id},
            )
        finally:
            if runtime.monitor_task is not None and not runtime.monitor_task.done():
                runtime.monitor_task.cancel()

    def _sync_record_counts(self, runtime: _SessionRuntime) -> None:
        runtime.pipeline._sync_external_stats()
        m = runtime.pipeline.metrics
        runtime.record.packets_parsed = m.packets_parsed
        runtime.record.packets_processed = m.packets_processed
        runtime.record.packets_skipped = m.packets_skipped
        runtime.record.packets_malformed = m.packets_malformed
        runtime.record.bytes_total = runtime.bytes_total
        runtime.record.flows_count = runtime.flow_table.total_flows_created
        runtime.record.alerts_count = len(runtime.aggregator.active_alerts())

    def _active_elapsed_sec(self, runtime: _SessionRuntime) -> float:
        now = runtime.end_mono if runtime.end_mono is not None else time.monotonic()
        extra_pause = (
            (now - runtime.pause_started_mono)
            if runtime.pause_started_mono is not None
            else 0.0
        )
        return max(1e-4, now - runtime.start_mono - runtime.paused_total_sec - extra_pause)

    def _compute_metrics_snapshot(self, runtime: _SessionRuntime) -> MetricsSnapshotSchema:
        runtime.pipeline._sync_external_stats()
        m = runtime.pipeline.metrics
        elapsed = self._active_elapsed_sec(runtime)
        pps = round(m.packets_processed / elapsed, 2)
        fps = round(runtime.flow_table.total_flows_created / elapsed, 2)

        if runtime.latencies_ms:
            arr = np.asarray(runtime.latencies_ms, dtype=np.float64)
            p50 = round(float(np.percentile(arr, 50)), 3)
            p95 = round(float(np.percentile(arr, 95)), 3)
            p99 = round(float(np.percentile(arr, 99)), 3)
        else:
            p50 = p95 = p99 = 0.0

        rss_mb = round(self._process.memory_info().rss / (1024 * 1024), 2)
        return MetricsSnapshotSchema(
            session_id=runtime.record.session_id,
            timestamp=datetime.now(timezone.utc),
            queue_depth=m.queue_depth,
            queue_maxsize=m.queue_maxsize,
            dropped_packets=m.dropped_packets,
            backpressure_events=m.backpressure_events,
            packets_per_sec=pps,
            flows_per_sec=fps,
            latency_p50_ms=p50,
            latency_p95_ms=p95,
            latency_p99_ms=p99,
            memory_rss_mb=rss_mb,
            flows_active=m.flows_active,
            flows_evicted=m.flows_evicted,
            stage_delay_ms_last=round(m.stage_delay_ms_last, 3),
        )

    @staticmethod
    def _flow_to_summary(
        session_id: str, flow: FlowRecord, updated_at: datetime
    ) -> FlowSummaryItem:
        src_ip, src_port, dst_ip, dst_port, proto = flow.key
        return FlowSummaryItem(
            session_id=session_id,
            flow_id=flow.flow_id,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=proto,
            packets=flow.packets,
            bytes=flow.bytes,
            first_ts=flow.first_ts,
            last_ts=flow.last_ts,
            reverse_seen=flow.reverse_seen,
            tcp_flags=dict(flow.tcp_flag_counts),
            iat_mean=round(flow.iat_stats.mean_iat, 6),
            iat_stddev=round(flow.iat_stats.stddev, 6),
            updated_at=updated_at,
        )

    def get_session(self, session_id: str) -> SessionRecord:
        runtime = self._runtimes.get(session_id)
        if runtime is not None and runtime.record.status in ("running", "paused"):
            self._sync_record_counts(runtime)
            return runtime.record.model_copy()
        rec = self.repo.get_session(session_id)
        if rec is None:
            raise SessionNotFoundError(session_id)
        return rec

    def list_sessions(self, *, limit: int = 50, offset: int = 0) -> list[SessionRecord]:
        return self.repo.list_sessions(limit=limit, offset=offset)

    async def pause_session(self, session_id: str) -> SessionRecord:
        runtime = self._runtimes.get(session_id)
        if runtime is None:
            if self.repo.get_session(session_id) is None:
                raise SessionNotFoundError(session_id)
            raise InvalidSessionStateError(f"Session {session_id} is not active")
        if runtime.record.status != "running":
            raise InvalidSessionStateError(
                f"Cannot pause session in state {runtime.record.status!r}"
            )
        runtime.source.pause()
        runtime.pause_started_mono = time.monotonic()
        runtime.record.status = "paused"
        self._sync_record_counts(runtime)
        self.repo.update_session(runtime.record)
        return runtime.record.model_copy()

    async def resume_session(self, session_id: str) -> SessionRecord:
        runtime = self._runtimes.get(session_id)
        if runtime is None:
            if self.repo.get_session(session_id) is None:
                raise SessionNotFoundError(session_id)
            raise InvalidSessionStateError(f"Session {session_id} is not active")
        if runtime.record.status != "paused":
            raise InvalidSessionStateError(
                f"Cannot resume session in state {runtime.record.status!r}"
            )
        if runtime.pause_started_mono is not None:
            runtime.paused_total_sec += time.monotonic() - runtime.pause_started_mono
            runtime.pause_started_mono = None
        runtime.source.resume()
        runtime.record.status = "running"
        self._sync_record_counts(runtime)
        self.repo.update_session(runtime.record)
        return runtime.record.model_copy()

    async def stop_session(self, session_id: str) -> SessionRecord:
        runtime = self._runtimes.get(session_id)
        if runtime is None:
            rec = self.repo.get_session(session_id)
            if rec is None:
                raise SessionNotFoundError(session_id)
            return rec
        if runtime.record.status in ("completed", "stopped", "failed"):
            return runtime.record.model_copy()

        runtime.source.stop()
        if runtime.task is not None and not runtime.task.done():
            try:
                await asyncio.wait_for(runtime.task, timeout=5.0)
            except asyncio.TimeoutError:
                runtime.task.cancel()
                await asyncio.gather(runtime.task, return_exceptions=True)

        rec = self.repo.get_session(session_id) or runtime.record
        return rec

    async def wait_for_session(self, session_id: str, timeout: float = 30.0) -> SessionRecord:
        """Wait for an active session's background task to complete (used in tests/shutdown)."""
        runtime = self._runtimes.get(session_id)
        if runtime is not None and runtime.task is not None and not runtime.task.done():
            await asyncio.wait_for(runtime.task, timeout=timeout)
        return self.get_session(session_id)

    async def shutdown(self) -> None:
        """Stop all running sessions cleanly on app shutdown."""
        for sid, runtime in list(self._runtimes.items()):
            if runtime.record.status in ("running", "paused"):
                await self.stop_session(sid)

    def _resolve_target_session_id(self, session_id: str | None) -> str | None:
        if session_id is not None:
            return session_id
        if self._latest_session_id is not None:
            return self._latest_session_id
        sessions = self.repo.list_sessions(limit=1)
        return sessions[0].session_id if sessions else None

    def get_stats(self, *, session_id: str | None = None) -> StatsResponse:
        target_id = self._resolve_target_session_id(session_id)
        runtime = self._runtimes.get(target_id) if target_id else None

        if runtime is not None and runtime.record.status in ("running", "paused"):
            self._sync_record_counts(runtime)
            elapsed = self._active_elapsed_sec(runtime)
            alerts = runtime.aggregator.active_alerts()
            sev_dist: Counter[str] = Counter(a.severity for a in alerts)
            cls_dist: Counter[str] = Counter(a.threat_class for a in alerts)
            top = sorted(
                runtime.ip_stats.items(), key=lambda kv: kv[1][1], reverse=True
            )[:10]
            ts_points = [
                TrafficPoint(
                    ts=float(sec),
                    pps=float(vals[0]),
                    bps=float(vals[1] * 8),
                    packets=vals[0],
                )
                for sec, vals in runtime.ts_buckets.items()
            ]
            return StatsResponse(
                session_id=target_id,
                data_origin=runtime.record.data_origin,
                packets_parsed=runtime.record.packets_parsed,
                packets_processed=runtime.record.packets_processed,
                bytes_total=runtime.bytes_total,
                flows_count=runtime.record.flows_count,
                alerts_count=len(alerts),
                pps=round(runtime.record.packets_processed / elapsed, 2),
                bps=round((runtime.bytes_total * 8.0) / elapsed, 2),
                protocol_mix=dict(runtime.protocol_counts),
                severity_distribution=dict(sev_dist),
                threat_class_distribution=dict(cls_dist),
                top_talkers=[
                    TopTalker(ip=ip, packets=vals[0], bytes=vals[1]) for ip, vals in top
                ],
                timeseries=ts_points,
            )

        rec = self.repo.get_session(target_id) if target_id else None
        proto_mix, sev_dist_db, cls_dist_db, talkers, flows_total, alerts_total = (
            self.repo.get_stats_aggregates(session_id=target_id)
        )
        pps = 0.0
        bps = 0.0
        timeseries: list[TrafficPoint] = []
        if runtime is not None:
            elapsed = self._active_elapsed_sec(runtime)
            pps = round(runtime.record.packets_processed / elapsed, 2)
            bps = round((runtime.bytes_total * 8.0) / elapsed, 2)
            timeseries = [
                TrafficPoint(
                    ts=float(sec),
                    pps=float(vals[0]),
                    bps=float(vals[1] * 8),
                    packets=vals[0],
                )
                for sec, vals in runtime.ts_buckets.items()
            ]

        return StatsResponse(
            session_id=target_id,
            data_origin=rec.data_origin if rec else None,
            packets_parsed=rec.packets_parsed if rec else 0,
            packets_processed=rec.packets_processed if rec else 0,
            bytes_total=rec.bytes_total if rec else 0,
            flows_count=rec.flows_count if rec else flows_total,
            alerts_count=rec.alerts_count if rec else alerts_total,
            pps=pps,
            bps=bps,
            protocol_mix=proto_mix,
            severity_distribution=sev_dist_db,
            threat_class_distribution=cls_dist_db,
            top_talkers=talkers,
            timeseries=timeseries,
        )

    def get_metrics(self, *, session_id: str | None = None) -> MetricsResponse:
        target_id = self._resolve_target_session_id(session_id)
        runtime = self._runtimes.get(target_id) if target_id else None
        snapshots = self.repo.list_metrics_snapshots(session_id=target_id, limit=100)

        if runtime is not None and runtime.record.status in ("running", "paused"):
            current = self._compute_metrics_snapshot(runtime)
        elif snapshots:
            current = snapshots[-1]
        else:
            rss_mb = round(self._process.memory_info().rss / (1024 * 1024), 2)
            current = MetricsSnapshotSchema(
                session_id=target_id,
                timestamp=datetime.now(timezone.utc),
                queue_depth=0,
                queue_maxsize=self.settings.queue_maxsize,
                memory_rss_mb=rss_mb,
            )
        return MetricsResponse(current=current, snapshots=snapshots)

    def build_ws_stats_payload(self, session_id: str | None = None) -> dict[str, Any]:
        stats = self.get_stats(session_id=session_id)
        metrics = self.get_metrics(session_id=stats.session_id)
        return {
            "stats": stats.model_dump(mode="json"),
            "metrics": metrics.current.model_dump(mode="json"),
        }

    def build_json_report(self, session_id: str) -> SessionJsonReport:
        record = self.get_session(session_id)
        stats = self.get_stats(session_id=session_id)
        metrics_resp = self.get_metrics(session_id=session_id)
        alerts, _total = self.repo.list_alerts(session_id=session_id, limit=10_000, offset=0)
        cfg = self.repo.get_latest_config_snapshot(session_id)

        notes = [
            "Passive, read-only unidirectional IP analysis; "
            "no active probing or payload decryption performed."
        ]
        if record.data_origin == "SYNTHETIC":
            notes.append(
                "SYNTHETIC: Alerts in this session originate from a labelled synthetic capture."
            )

        return SessionJsonReport(
            generated_at=datetime.now(timezone.utc),
            passive_only=True,
            session=record,
            stats=stats,
            metrics=metrics_resp.current,
            alerts=alerts,
            summary_notes=notes,
            config_snapshot=cfg,
        )
