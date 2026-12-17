"""P1 Detector: Volumetric/protocol DDoS (SYN flood, spoofed-source flood, UDP amplification)."""

from __future__ import annotations

from app.alerts.scoring import WeightedSignal
from app.detectors.base import DetectorContext, build_alert
from app.schemas.alert import Alert, EvidenceItem, Severity, ThreatClass
from app.schemas.window import WindowFeatures


class DdosDetector:
    """Detect SYN floods, spoofed-source floods, and UDP amplification on dst windows."""

    name = "ddos"
    threat_class: ThreatClass = "ddos"
    model_version = "0.1.0-rules"
    required_evidence = ["reverse_ack_traffic", "request_origin_visibility"]

    def __init__(
        self,
        *,
        ctx: DetectorContext | None = None,
        min_syn_packets: int = 80,
        min_pps: float = 16.0,
        syn_only_ratio_threshold: float = 0.70,
        ack_to_syn_max: float = 0.25,
        spoof_entropy_threshold: float = 2.5,
        min_reflector_packets: int = 25,
        min_reflector_bytes: int = 10_000,
        ewma_z_threshold: float = 3.0,
        min_confidence: float = 0.45,
    ) -> None:
        self.ctx = ctx or DetectorContext()
        self.min_syn_packets = min_syn_packets
        self.min_pps = min_pps
        self.syn_only_ratio_threshold = syn_only_ratio_threshold
        self.ack_to_syn_max = ack_to_syn_max
        self.spoof_entropy_threshold = spoof_entropy_threshold
        self.min_reflector_packets = min_reflector_packets
        self.min_reflector_bytes = min_reflector_bytes
        self.ewma_z_threshold = ewma_z_threshold
        self.min_confidence = min_confidence

    def update(self, window: WindowFeatures) -> list[Alert]:
        if window.scope != "dst" or window.window_type != "tumbling_5s":
            return []

        is_syn_flood = (
            window.tcp_packets >= self.min_syn_packets
            and window.pps >= self.min_pps
            and window.syn_only_ratio >= self.syn_only_ratio_threshold
            and (window.ack_to_syn_ratio is None or window.ack_to_syn_ratio <= self.ack_to_syn_max)
        )
        is_udp_amp = (
            window.udp_reflector_packets >= self.min_reflector_packets
            and window.udp_reflector_bytes >= self.min_reflector_bytes
        )

        if not (is_syn_flood or is_udp_amp):
            return []

        evidence: list[EvidenceItem] = []
        signals: list[WeightedSignal] = []
        missing_discounts: dict[str, float] = {}
        visibility_notes: list[str] = []

        if is_syn_flood:
            evidence.append(
                EvidenceItem(
                    feature="syn_only_ratio",
                    value=round(window.syn_only_ratio, 4),
                    threshold=self.syn_only_ratio_threshold,
                    description="Fraction of TCP packets carrying SYN without ACK",
                    evidence_level="observed",
                )
            )
            evidence.append(
                EvidenceItem(
                    feature="pps",
                    value=round(window.pps, 2),
                    threshold=self.min_pps,
                    description="Observed packet rate toward destination",
                    evidence_level="observed",
                )
            )
            signals.append(
                WeightedSignal(
                    "syn_only_ratio",
                    0.40,
                    min(1.0, window.syn_only_ratio / max(self.syn_only_ratio_threshold, 1e-6)),
                )
            )
            signals.append(
                WeightedSignal("pps_rate", 0.30, min(1.0, window.pps / (self.min_pps * 3.0)))
            )

            if window.src_ip_entropy >= self.spoof_entropy_threshold and window.unique_src_ips >= 8:
                evidence.append(
                    EvidenceItem(
                        feature="src_ip_entropy",
                        value=round(window.src_ip_entropy, 3),
                        threshold=self.spoof_entropy_threshold,
                        description=(
                            "High source-IP Shannon entropy indicates spoofed or distributed flood"
                        ),
                        evidence_level="indicator",
                    )
                )
                signals.append(
                    WeightedSignal(
                        "src_ip_entropy",
                        0.20,
                        min(1.0, window.src_ip_entropy / 4.0),
                    )
                )
            else:
                signals.append(
                    WeightedSignal(
                        "ack_deficit",
                        0.20,
                        1.0 if (window.ack_to_syn_ratio or 0.0) < 0.05 else 0.7,
                    )
                )

            if window.baseline_warmed_up:
                z_strength = min(
                    1.0,
                    max(0.0, window.baseline_pps_zscore / (self.ewma_z_threshold * 2.0)),
                )
                signals.append(WeightedSignal("ewma_pps_zscore", 0.10, z_strength))
                if window.baseline_pps_zscore >= self.ewma_z_threshold:
                    evidence.append(
                        EvidenceItem(
                            feature="baseline_pps_zscore",
                            value=round(window.baseline_pps_zscore, 2),
                            threshold=self.ewma_z_threshold,
                            description="Destination packet rate z-score vs EWMA baseline",
                            evidence_level="indicator",
                        )
                    )
            else:
                signals.append(WeightedSignal("ewma_pps_zscore", 0.10, 0.5))

            if not window.reverse_seen:
                missing_discounts["reverse_ack_traffic"] = 0.15
                visibility_notes.append(
                    "Reverse-direction SYN-ACK/ACK traffic not observed; "
                    "victim saturation cannot be directly confirmed."
                )

            protocol = "TCP"
            top_src = window.extra.get("top_src")
            src_label = (
                "multiple"
                if window.unique_src_ips > 1
                else (str(top_src) if top_src is not None else None)
            )
            if window.src_ip_entropy >= self.spoof_entropy_threshold and window.unique_src_ips >= 8:
                subtype = "spoofed-source SYN flood"
            else:
                subtype = "TCP SYN flood"

        else:
            # UDP amplification-like indicator
            evidence.append(
                EvidenceItem(
                    feature="udp_reflector_packets",
                    value=window.udp_reflector_packets,
                    threshold=self.min_reflector_packets,
                    description="Large UDP packets (>=256B) from well-known reflector ports",
                    evidence_level="observed",
                )
            )
            evidence.append(
                EvidenceItem(
                    feature="udp_reflector_bytes",
                    value=window.udp_reflector_bytes,
                    threshold=self.min_reflector_bytes,
                    description="Total UDP amplification-like payload volume toward victim",
                    evidence_level="observed",
                )
            )
            evidence.append(
                EvidenceItem(
                    feature="udp_amplification_inference",
                    value=",".join(str(p) for p in window.udp_reflector_ports),
                    threshold="reflector_ports",
                    description=(
                        "Amplification inferred from reflector-port response stream "
                        "without outbound request visibility"
                    ),
                    evidence_level="inferred",
                )
            )
            signals.append(
                WeightedSignal(
                    "udp_reflector_packets",
                    0.50,
                    min(1.0, window.udp_reflector_packets / (self.min_reflector_packets * 2.0)),
                )
            )
            signals.append(
                WeightedSignal(
                    "udp_reflector_bytes",
                    0.50,
                    min(1.0, window.udp_reflector_bytes / (self.min_reflector_bytes * 4.0)),
                )
            )
            missing_discounts["request_origin_visibility"] = 0.20
            visibility_notes.append(
                "One-way capture cannot observe original spoofed UDP requests sent to "
                "reflectors; amplification is inferred from large reflector responses."
            )
            protocol = "UDP"
            src_label = "multiple" if window.unique_src_ips > 1 else None
            subtype = "UDP reflection/amplification"

        severity = self._compute_severity(window, is_udp_amp)
        alert = build_alert(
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
                f"Detected {subtype} targeting {window.dst_ip}: "
                f"{window.packet_count} packets ({window.pps:.1f} pps) across "
                f"{window.unique_src_ips} observed source(s)."
            ),
            recommended_steps=[
                f"Verify edge ACLs or rate-limiting rules for destination {window.dst_ip}.",
                "Inspect upstream peering telemetry for source-address validation (BCP 38) "
                "or reflector port filtering.",
            ],
            visibility_notes=visibility_notes,
            ctx=self.ctx,
            src_ip=src_label,
            dst_ip=window.dst_ip,
        )
        return [alert] if alert.confidence >= self.min_confidence else []

    def _compute_severity(self, window: WindowFeatures, is_udp_amp: bool) -> Severity:
        if window.pps >= 200.0 or window.udp_reflector_bytes >= 200_000:
            return "critical"
        if window.pps >= 80.0 or (is_udp_amp and window.udp_reflector_bytes >= 50_000):
            return "high"
        if window.pps >= 30.0 or window.udp_reflector_packets >= 40:
            return "medium"
        return "low"
