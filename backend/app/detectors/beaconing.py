"""P3 Detector: Botnet C2 beaconing via inter-arrival periodicity and benign allowlist."""

from __future__ import annotations

from pathlib import Path

import yaml

from app.alerts.scoring import WeightedSignal
from app.detectors.base import DetectorContext, build_alert
from app.schemas.alert import Alert, EvidenceItem, Severity, ThreatClass
from app.schemas.window import WindowFeatures


def _load_benign_allowlist(path: Path | None) -> tuple[set[int], set[str]]:
    if path is None or not path.is_file():
        return set(), set()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    ports = {
        int(entry["port"])
        for entry in data.get("benign_periodic_ports", [])
        if isinstance(entry, dict) and "port" in entry
    }
    ips = {str(ip).strip() for ip in data.get("benign_periodic_ips", []) if str(ip).strip()}
    return ports, ips


class BeaconingDetector:
    """Detect periodic C2 beaconing on per-(src, dst, dst_port) 60s sliding windows."""

    name = "beaconing"
    threat_class: ThreatClass = "beaconing"
    model_version = "0.1.0-rules"
    required_evidence = ["reverse_c2_responses"]

    def __init__(
        self,
        *,
        ctx: DetectorContext | None = None,
        allowlist_path: Path | None = Path("data/benign_allowlist.yaml"),
        min_events: int = 8,
        min_iat_mean: float = 0.5,
        max_iat_cv: float = 0.35,
        max_mad_ratio: float = 0.30,
        min_periodicity_score: float = 0.55,
        max_pkt_size_mean: float = 600.0,
        max_pkt_size_cv: float = 0.35,
        min_confidence: float = 0.50,
    ) -> None:
        self.ctx = ctx or DetectorContext()
        ports, ips = _load_benign_allowlist(allowlist_path)
        self.benign_ports = ports
        self.benign_ips = ips
        self.min_events = min_events
        self.min_iat_mean = min_iat_mean
        self.max_iat_cv = max_iat_cv
        self.max_mad_ratio = max_mad_ratio
        self.min_periodicity_score = min_periodicity_score
        self.max_pkt_size_mean = max_pkt_size_mean
        self.max_pkt_size_cv = max_pkt_size_cv
        self.min_confidence = min_confidence

    def evaluate_window(self, window: WindowFeatures) -> Alert | None:
        """Evaluate window and return scored Alert before min_confidence filtering."""
        if window.scope != "pair_port" or window.window_type != "sliding_60s":
            return None
        if window.packet_count < self.min_events or window.iat_count < (self.min_events - 1):
            return None
        if window.iat_mean < self.min_iat_mean:
            return None

        mad_ratio = window.iat_mad / max(window.iat_mean, 1e-6)
        if (
            window.iat_cv > self.max_iat_cv
            or mad_ratio > self.max_mad_ratio
            or window.iat_periodicity_score < self.min_periodicity_score
        ):
            return None
        if (
            window.pkt_size_mean > self.max_pkt_size_mean
            or window.pkt_size_cv > self.max_pkt_size_cv
        ):
            return None

        evidence = [
            EvidenceItem(
                feature="iat_cv",
                value=round(window.iat_cv, 4),
                threshold=self.max_iat_cv,
                description="Low inter-arrival coefficient of variation indicates regular timing",
                evidence_level="indicator",
            ),
            EvidenceItem(
                feature="iat_periodicity_score",
                value=round(window.iat_periodicity_score, 4),
                threshold=self.min_periodicity_score,
                description="Spectral/FFT periodicity concentration across binned arrival times",
                evidence_level="indicator",
            ),
            EvidenceItem(
                feature="pkt_size_cv",
                value=round(window.pkt_size_cv, 4),
                threshold=self.max_pkt_size_cv,
                description="Consistent small packet sizes across repeated connections",
                evidence_level="observed",
            ),
        ]
        signals = [
            WeightedSignal(
                "iat_regularity",
                0.40,
                max(0.0, min(1.0, 1.0 - (window.iat_cv / max(self.max_iat_cv, 1e-6)) * 0.5)),
            ),
            WeightedSignal("periodicity_score", 0.35, min(1.0, window.iat_periodicity_score)),
            WeightedSignal(
                "size_consistency",
                0.25,
                max(
                    0.0,
                    min(1.0, 1.0 - (window.pkt_size_cv / max(self.max_pkt_size_cv, 1e-6)) * 0.5),
                ),
            ),
        ]

        missing_discounts: dict[str, float] = {}
        visibility_notes: list[str] = []
        if not window.reverse_seen:
            missing_discounts["reverse_c2_responses"] = 0.15
            visibility_notes.append(
                "Reverse C2 server responses were not observed; "
                "periodic behavior inferred from outbound check-ins."
            )

        extra_penalty = 0.0
        is_allowlisted = (
            (window.dst_port is not None and window.dst_port in self.benign_ports)
            or (window.dst_ip is not None and window.dst_ip in self.benign_ips)
        )
        if is_allowlisted:
            extra_penalty = 0.50
            visibility_notes.append(
                f"Destination port {window.dst_port} / host {window.dst_ip} "
                "matches benign periodic allowlist; confidence downgraded."
            )

        protocol = "UDP" if window.udp_packets >= window.tcp_packets else "TCP"
        severity: Severity = (
            "medium"
            if (window.packet_count >= 12 and window.iat_cv <= 0.20 and not is_allowlisted)
            else "low"
        )
        period_str = (
            f"~{window.iat_dominant_period:.2f}s"
            if window.iat_dominant_period is not None
            else f"{window.iat_mean:.2f}s"
        )
        return build_alert(
            window=window,
            detector_name=self.name,
            model_version=self.model_version,
            threat_class=self.threat_class,
            protocol=protocol,
            severity=severity,
            signals=signals,
            missing_discounts=missing_discounts,
            evidence=evidence,
            explanation=(
                f"Detected periodic beaconing from {window.src_ip} to "
                f"{window.dst_ip}:{window.dst_port} "
                f"({window.packet_count} events, period {period_str}, IAT CV={window.iat_cv:.3f})."
            ),
            recommended_steps=[
                f"Inspect host {window.src_ip} for scheduled tasks or unauthorized outbound "
                f"beacons to {window.dst_ip}:{window.dst_port}.",
                "Correlate destination IP/SNI with threat intelligence or "
                "authorized update services.",
            ],
            visibility_notes=visibility_notes,
            ctx=self.ctx,
            extra_penalty=extra_penalty,
        )

    def update(self, window: WindowFeatures) -> list[Alert]:
        alert = self.evaluate_window(window)
        if alert is None or alert.confidence < self.min_confidence:
            return []
        return [alert]
