"""Standardized Pydantic v2 Alert Schema (Section 6 + Differentiators D1/D2)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

ThreatClass = Literal[
    "ddos",
    "scanning",
    "beaconing",
    "dga_dns",
    "exfiltration",
    "encrypted_malware",
]

Severity = Literal["low", "medium", "high", "critical"]
EvidenceLevel = Literal["observed", "indicator", "inferred"]
DataOrigin = Literal["REAL_CAPTURE", "SYNTHETIC", "LIVE"]


class EvidenceItem(BaseModel):
    """Single supporting feature/threshold observation for an alert."""

    feature: str
    value: float | int | str | bool
    threshold: float | int | str | bool
    description: str
    evidence_level: EvidenceLevel


class EvidenceLevelSummary(BaseModel):
    """Summary counts of evidence items by level."""

    observed: int = Field(default=0, ge=0)
    indicator: int = Field(default=0, ge=0)
    inferred: int = Field(default=0, ge=0)
    highest: EvidenceLevel = "observed"


class Alert(BaseModel):
    """Standardized UMBRA threat alert emitted by detectors and AlertAggregator."""

    alert_id: str = Field(min_length=1)
    timestamp: datetime
    flow_id: str | None = None
    flow_ids: list[str] = Field(default_factory=list)
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str = Field(min_length=1)
    threat_class: ThreatClass
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_level_summary: EvidenceLevelSummary
    detector: str = Field(min_length=1)
    model_version: str = Field(min_length=1)
    evidence: list[EvidenceItem] = Field(min_length=1)
    explanation: str = Field(min_length=1)
    recommended_steps: list[str] = Field(default_factory=list)
    visibility_notes: list[str] = Field(default_factory=list)
    detection_latency_ms: float = Field(ge=0.0)
    data_origin: DataOrigin = "SYNTHETIC"
    session_id: str = Field(default="default", min_length=1)

    # Differentiator D1 & D2 metadata
    first_evidence_ts: float | None = None
    last_evidence_ts: float | None = None
    confidence_breakdown: dict[str, float] = Field(default_factory=dict)


def summarize_evidence_levels(items: list[EvidenceItem]) -> EvidenceLevelSummary:
    """Build EvidenceLevelSummary from a non-empty list of EvidenceItem."""
    obs = sum(1 for e in items if e.evidence_level == "observed")
    ind = sum(1 for e in items if e.evidence_level == "indicator")
    inf = sum(1 for e in items if e.evidence_level == "inferred")
    if inf > 0:
        highest: EvidenceLevel = "inferred"
    elif ind > 0:
        highest = "indicator"
    else:
        highest = "observed"
    return EvidenceLevelSummary(
        observed=obs,
        indicator=ind,
        inferred=inf,
        highest=highest,
    )
