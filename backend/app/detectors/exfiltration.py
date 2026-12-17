"""P5 Detector: Data exfiltration via asymmetric host-pair volume & EWMA baseline."""

from __future__ import annotations

from pathlib import Path

import yaml

from app.alerts.scoring import WeightedSignal
from app.detectors.base import DetectorContext, build_alert
from app.schemas.alert import Alert, EvidenceItem, Severity, ThreatClass
from app.schemas.window import WindowFeatures


def _load_exfil_allowlist(
    path: Path | None,
) -> tuple[set[str], set[int], set[tuple[str, str]]]:
    if path is None or not path.is_file():
        return set(), set(), set()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    ips = {str(ip).strip() for ip in data.get("benign_exfil_ips", []) if str(ip).strip()}
    ports = {int(p) for p in data.get("benign_exfil_ports", [])}
    pairs: set[tuple[str, str]] = set()
    for entry in data.get("benign_exfil_pairs", []):
        if isinstance(entry, str) and "->" in entry:
            s, _, d = entry.partition("->")
            if s.strip() and d.strip():
                pairs.add((s.strip(), d.strip()))
    return ips, ports, pairs


class ExfiltrationDetector:
    """Detect sustained asymmetric outbound transfers on per-(src,dst,port) windows."""

    name = "exfiltration"
    threat_class: ThreatClass = "exfiltration"
    model_version = "0.1.0-rules"
    required_evidence = ["inbound_return_traffic", "ewma_host_baseline"]

    def __init__(
        self,
        *,
        ctx: DetectorContext | None = None,
        allowlist_path: Path | None = Path("data/benign_allowlist.yaml"),
        allowlist_ips: set[str] | None = None,
        min_outbound_bytes: int = 120_000,
        min_packets: int = 60,
        min_duration_sec: float = 4.0,
        min_byte_ratio: float = 8.0,
        ratio_z_threshold: float = 3.0,
        bps_z_threshold: float = 3.0,
        min_confidence: float = 0.45,
    ) -> None:
        self.ctx = ctx or DetectorContext()
        yaml_ips, yaml_ports, yaml_pairs = _load_exfil_allowlist(allowlist_path)
        self.benign_ips = yaml_ips | set(allowlist_ips or set())
        self.benign_ports = yaml_ports
        self.benign_pairs = yaml_pairs

        self.min_outbound_bytes = min_outbound_bytes
        self.min_packets = min_packets
        self.min_duration_sec = min_duration_sec
        self.min_byte_ratio = min_byte_ratio
        self.ratio_z_threshold = ratio_z_threshold
        self.bps_z_threshold = bps_z_threshold
        self.min_confidence = min_confidence

    def evaluate_window(self, window: WindowFeatures) -> Alert | None:
        """Evaluate one WindowFeatures object and return scored Alert before threshold filter."""
        if window.scope != "pair_port" or window.window_type != "sliding_60s":
            return None
        if window.src_ip is None or window.dst_ip is None:
            return None

        span_sec = max(0.0, window.last_ts - window.first_ts)
        if (
            window.outbound_bytes < self.min_outbound_bytes
            or window.packet_count < self.min_packets
            or span_sec < self.min_duration_sec
        ):
            return None

        has_reverse = window.reverse_seen and window.inbound_bytes > 0
        ratio = window.outbound_inbound_ratio

        ratio_anomaly = (
            ratio is not None and ratio >= self.min_byte_ratio
        ) or (
            window.baseline_warmed_up
            and window.baseline_ratio_zscore >= self.ratio_z_threshold
        )
        one_way_sustained = not has_reverse and window.outbound_bytes >= self.min_outbound_bytes

        if has_reverse and not ratio_anomaly:
            return None
        if not (ratio_anomaly or one_way_sustained):
            return None

        evidence: list[EvidenceItem] = [
            EvidenceItem(
                feature="outbound_bytes",
                value=window.outbound_bytes,
                threshold=self.min_outbound_bytes,
                description="Sustained outbound byte volume toward destination",
                evidence_level="observed",
            ),
            EvidenceItem(
                feature="transfer_duration_sec",
                value=round(span_sec, 2),
                threshold=self.min_duration_sec,
                description="Observed duration of sustained outbound flow",
                evidence_level="observed",
            ),
        ]

        signals: list[WeightedSignal] = [
            WeightedSignal(
                "outbound_volume",
                0.40,
                min(1.0, window.outbound_bytes / (self.min_outbound_bytes * 2.0)),
            ),
            WeightedSignal(
                "sustained_duration",
                0.20,
                min(1.0, span_sec / (self.min_duration_sec * 1.5)),
            ),
        ]

        missing_discounts: dict[str, float] = {}
        visibility_notes: list[str] = []

        if has_reverse and ratio is not None:
            evidence.append(
                EvidenceItem(
                    feature="outbound_inbound_ratio",
                    value=round(ratio, 2),
                    threshold=self.min_byte_ratio,
                    description="Asymmetric outbound-to-inbound byte ratio for host pair",
                    evidence_level="indicator",
                )
            )
            signals.append(
                WeightedSignal(
                    "byte_ratio",
                    0.30,
                    min(1.0, ratio / (self.min_byte_ratio * 2.0)),
                )
            )
        else:
            missing_discounts["inbound_return_traffic"] = 0.20
            visibility_notes.append(
                "Inbound return traffic from destination was not observed in one-way capture; "
                "byte-ratio asymmetry is inferred from unidirectional volume."
            )
            signals.append(WeightedSignal("byte_ratio", 0.30, 0.70))

        if window.baseline_warmed_up:
            z_val = max(window.baseline_ratio_zscore, window.baseline_bps_zscore)
            if window.baseline_ratio_zscore >= self.ratio_z_threshold:
                evidence.append(
                    EvidenceItem(
                        feature="baseline_ratio_zscore",
                        value=round(window.baseline_ratio_zscore, 2),
                        threshold=self.ratio_z_threshold,
                        description="Outbound/inbound byte-ratio z-score vs host EWMA baseline",
                        evidence_level="indicator",
                    )
                )
            elif window.baseline_bps_zscore >= self.bps_z_threshold:
                evidence.append(
                    EvidenceItem(
                        feature="baseline_bps_zscore",
                        value=round(window.baseline_bps_zscore, 2),
                        threshold=self.bps_z_threshold,
                        description="Outbound bitrate z-score vs host EWMA baseline",
                        evidence_level="indicator",
                    )
                )
            signals.append(
                WeightedSignal(
                    "ewma_baseline_zscore",
                    0.10,
                    min(1.0, max(0.0, z_val / (self.ratio_z_threshold * 2.0))),
                )
            )
        else:
            missing_discounts["ewma_host_baseline"] = 0.05
            visibility_notes.append(
                "Per-host EWMA baseline still warming up; baseline z-score not yet available."
            )
            signals.append(WeightedSignal("ewma_baseline_zscore", 0.10, 0.4))

        extra_penalty = 0.0
        is_allowlisted = (
            window.dst_ip in self.benign_ips
            or window.src_ip in self.benign_ips
            or (window.dst_port is not None and window.dst_port in self.benign_ports)
            or (window.src_ip, window.dst_ip) in self.benign_pairs
        )
        if is_allowlisted:
            extra_penalty = 0.60
            visibility_notes.append(
                f"Transfer involving {window.src_ip} -> {window.dst_ip}:{window.dst_port} "
                "matches authorized backup/update allowlist; confidence downgraded."
            )

        protocol = "UDP" if window.udp_packets > window.tcp_packets else "TCP"
        severity: Severity = (
            "high"
            if (window.outbound_bytes >= 500_000 and not is_allowlisted)
            else ("medium" if not is_allowlisted else "low")
        )
        ratio_txt = f"{ratio:.1f}:1" if ratio is not None else "one-way (inbound=0)"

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
                f"Observed asymmetric outbound transfer indicators from {window.src_ip} to "
                f"{window.dst_ip}:{window.dst_port} ({window.outbound_bytes:,} bytes out over "
                f"{span_sec:.1f}s; ratio={ratio_txt})."
            ),
            recommended_steps=[
                f"Verify whether {window.src_ip} is authorized to transfer bulk data to "
                f"{window.dst_ip}:{window.dst_port}.",
                "Correlate host process/endpoint telemetry with observed outbound byte volume.",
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
