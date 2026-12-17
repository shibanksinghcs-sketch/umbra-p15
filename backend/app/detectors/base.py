"""Detector protocol, shared context, and Alert construction helper."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol, runtime_checkable

from app.alerts.scoring import WeightedSignal, compute_visibility_confidence
from app.schemas.alert import (
    Alert,
    DataOrigin,
    EvidenceItem,
    Severity,
    ThreatClass,
    summarize_evidence_levels,
)
from app.schemas.window import WindowFeatures


@dataclass(slots=True)
class DetectorContext:
    """Runtime metadata shared with detectors for alert enrichment and latency measurement."""

    session_id: str = "default"
    data_origin: DataOrigin = "SYNTHETIC"
    replay_speed: str = "max"


@runtime_checkable
class Detector(Protocol):
    """Unified detector protocol implemented by P1-P6 detectors."""

    name: str
    threat_class: ThreatClass
    required_evidence: list[str]

    def update(self, window: WindowFeatures) -> list[Alert]:
        """Inspect a WindowFeatures object and emit zero or more Alerts."""
        ...


def compute_detection_latency_ms(window: WindowFeatures) -> float:
    """Compute alert detection latency in ms (ingest-time based at max speed)."""
    if window.last_packet_ingest_ts is None:
        return 0.0
    return max(0.0, round((time.monotonic() - window.last_packet_ingest_ts) * 1000.0, 3))


def build_alert(
    *,
    window: WindowFeatures,
    detector_name: str,
    model_version: str,
    threat_class: ThreatClass,
    protocol: str,
    severity: Severity,
    signals: list[WeightedSignal],
    missing_discounts: dict[str, float],
    evidence: list[EvidenceItem],
    explanation: str,
    recommended_steps: list[str],
    visibility_notes: list[str],
    ctx: DetectorContext,
    extra_penalty: float = 0.0,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    dst_port: int | None = None,
) -> Alert:
    """Construct and validate a Pydantic Alert with visibility-aware confidence."""
    confidence, breakdown = compute_visibility_confidence(
        signals,
        missing_evidence_discounts=missing_discounts,
        extra_penalty=extra_penalty,
    )
    flow_ids = list(window.contributing_flow_ids)
    emit_ts = datetime.fromtimestamp(window.last_ts or window.window_end, tz=timezone.utc)

    return Alert(
        alert_id=f"alt-{uuid.uuid4().hex[:12]}",
        timestamp=emit_ts,
        flow_id=flow_ids[0] if flow_ids else None,
        flow_ids=flow_ids,
        src_ip=src_ip if src_ip is not None else window.src_ip,
        dst_ip=dst_ip if dst_ip is not None else window.dst_ip,
        src_port=None,
        dst_port=dst_port if dst_port is not None else window.dst_port,
        protocol=protocol,
        threat_class=threat_class,
        severity=severity,
        confidence=confidence,
        evidence_level_summary=summarize_evidence_levels(evidence),
        detector=detector_name,
        model_version=model_version,
        evidence=evidence,
        explanation=explanation,
        recommended_steps=recommended_steps,
        visibility_notes=visibility_notes,
        detection_latency_ms=compute_detection_latency_ms(window),
        data_origin=ctx.data_origin,
        session_id=ctx.session_id,
        first_evidence_ts=window.first_ts,
        last_evidence_ts=window.last_ts,
        confidence_breakdown=breakdown,
    )
