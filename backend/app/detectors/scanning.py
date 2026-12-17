"""P2 Detector: Reconnaissance and port scanning (horizontal and vertical)."""

from __future__ import annotations

from pathlib import Path

import yaml

from app.alerts.scoring import WeightedSignal
from app.detectors.base import DetectorContext, build_alert
from app.schemas.alert import Alert, EvidenceItem, Severity, ThreatClass
from app.schemas.window import WindowFeatures


def _load_scanner_allowlist(path: Path | None) -> set[str]:
    if path is None or not path.is_file():
        return set()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    ips = data.get("benign_scanner_ips", [])
    return {str(ip).strip() for ip in ips if str(ip).strip()}


class ScanningDetector:
    """Detect horizontal and vertical port/host scanning from a source IP."""

    name = "scanning"
    threat_class: ThreatClass = "scanning"
    model_version = "0.1.0-rules"
    required_evidence = ["reverse_rst_icmp_responses"]

    def __init__(
        self,
        *,
        ctx: DetectorContext | None = None,
        allowlist_ips: set[str] | None = None,
        allowlist_path: Path | None = Path("data/benign_allowlist.yaml"),
        vertical_port_threshold: int = 15,
        horizontal_host_threshold: int = 10,
        max_packets_per_target: float = 3.0,
        min_confidence: float = 0.45,
    ) -> None:
        self.ctx = ctx or DetectorContext()
        self.allowlist_ips = set(allowlist_ips or set()) | _load_scanner_allowlist(allowlist_path)
        self.vertical_port_threshold = vertical_port_threshold
        self.horizontal_host_threshold = horizontal_host_threshold
        self.max_packets_per_target = max_packets_per_target
        self.min_confidence = min_confidence

    def update(self, window: WindowFeatures) -> list[Alert]:
        if window.scope != "src" or window.src_ip is None:
            return []
        if window.src_ip in self.allowlist_ips:
            return []

        is_vertical = (
            window.unique_dst_ports >= self.vertical_port_threshold
            and window.packets_per_target <= self.max_packets_per_target
            and window.packet_count >= self.vertical_port_threshold
        )
        is_horizontal = (
            window.unique_dst_ips >= self.horizontal_host_threshold
            and window.packets_per_target <= self.max_packets_per_target
            and window.packet_count >= self.horizontal_host_threshold
        )
        if not (is_vertical or is_horizontal):
            return []

        if is_vertical and is_horizontal:
            scan_mode = "horizontal+vertical"
        elif is_vertical:
            scan_mode = "vertical"
        else:
            scan_mode = "horizontal"

        evidence: list[EvidenceItem] = []
        signals: list[WeightedSignal] = []

        if is_vertical:
            evidence.append(
                EvidenceItem(
                    feature="unique_dst_ports",
                    value=window.unique_dst_ports,
                    threshold=self.vertical_port_threshold,
                    description="Distinct destination ports probed by source in window",
                    evidence_level="observed",
                )
            )
            signals.append(
                WeightedSignal(
                    "port_fanout",
                    0.45,
                    min(1.0, window.unique_dst_ports / (self.vertical_port_threshold * 2.0)),
                )
            )
        if is_horizontal:
            evidence.append(
                EvidenceItem(
                    feature="unique_dst_ips",
                    value=window.unique_dst_ips,
                    threshold=self.horizontal_host_threshold,
                    description="Distinct destination hosts probed by source in window",
                    evidence_level="observed",
                )
            )
            signals.append(
                WeightedSignal(
                    "host_fanout",
                    0.45,
                    min(1.0, window.unique_dst_ips / (self.horizontal_host_threshold * 2.0)),
                )
            )

        evidence.append(
            EvidenceItem(
                feature="packets_per_target",
                value=round(window.packets_per_target, 2),
                threshold=self.max_packets_per_target,
                description="Low packet count per target consistent with probe traffic",
                evidence_level="indicator",
            )
        )
        signals.append(
            WeightedSignal(
                "low_pkt_per_target",
                0.30,
                max(
                    0.0,
                    min(1.0, 1.0 - (window.packets_per_target - 1.0) / self.max_packets_per_target),
                ),
            )
        )

        if window.tcp_packets > 0:
            evidence.append(
                EvidenceItem(
                    feature="syn_only_ratio",
                    value=round(window.syn_only_ratio, 3),
                    threshold=0.60,
                    description="High SYN-only probe ratio on TCP fan-out",
                    evidence_level="observed",
                )
            )
            signals.append(WeightedSignal("syn_probe_ratio", 0.25, min(1.0, window.syn_only_ratio)))
            protocol = "TCP"
        else:
            signals.append(WeightedSignal("udp_probe_activity", 0.25, 0.7))
            protocol = "UDP"

        missing_discounts: dict[str, float] = {}
        visibility_notes: list[str] = []
        if not window.reverse_seen:
            missing_discounts["reverse_rst_icmp_responses"] = 0.15
            visibility_notes.append(
                "Return-path RST or ICMP unreachable responses were not observed; "
                "scan classification relies on outbound fan-out."
            )

        fanout_max = max(window.unique_dst_ports, window.unique_dst_ips)
        severity: Severity = (
            "high" if fanout_max >= 50 else ("medium" if fanout_max >= 20 else "low")
        )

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
                f"Detected {scan_mode} reconnaissance scan from {window.src_ip} across "
                f"{window.unique_dst_ports} ports and {window.unique_dst_ips} hosts "
                f"({window.packets_per_target:.2f} packets/target)."
            ),
            recommended_steps=[
                f"Check whether {window.src_ip} is an authorized vulnerability scanner.",
                "Review targeted hosts and exposed services for follow-on exploitation attempts.",
            ],
            visibility_notes=visibility_notes,
            ctx=self.ctx,
            src_ip=window.src_ip,
            dst_ip="multiple" if window.unique_dst_ips > 1 else None,
        )
        return [alert] if alert.confidence >= self.min_confidence else []
