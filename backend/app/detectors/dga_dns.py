"""P4 Detector: DGA domains and DNS tunnelling (lexical/rule scoring with ML hook)."""

from __future__ import annotations

from collections.abc import Callable

from app.alerts.scoring import WeightedSignal
from app.detectors.base import DetectorContext, build_alert
from app.schemas.alert import Alert, EvidenceItem, Severity, ThreatClass
from app.schemas.window import WindowFeatures


class DgaDnsDetector:
    """Detect DGA domain queries and DNS tunnelling activity per source host."""

    name = "dga_dns"
    threat_class: ThreatClass = "dga_dns"
    model_version = "0.1.0-lexical"
    required_evidence = ["dns_responses"]

    def __init__(
        self,
        *,
        ctx: DetectorContext | None = None,
        min_queries: int = 5,
        mean_entropy_threshold: float = 3.20,
        max_entropy_threshold: float = 3.55,
        ngram_threshold: float = 0.55,
        digit_ratio_threshold: float = 0.25,
        nxdomain_rate_threshold: float = 0.40,
        label_len_threshold: int = 28,
        subdomain_depth_threshold: int = 3,
        txt_ratio_threshold: float = 0.30,
        reg_domain_rate_threshold: int = 8,
        min_confidence: float = 0.45,
        dga_model_scorer: Callable[[tuple[str, ...]], float] | None = None,
    ) -> None:
        self.ctx = ctx or DetectorContext()
        self.min_queries = min_queries
        self.mean_entropy_threshold = mean_entropy_threshold
        self.max_entropy_threshold = max_entropy_threshold
        self.ngram_threshold = ngram_threshold
        self.digit_ratio_threshold = digit_ratio_threshold
        self.nxdomain_rate_threshold = nxdomain_rate_threshold
        self.label_len_threshold = label_len_threshold
        self.subdomain_depth_threshold = subdomain_depth_threshold
        self.txt_ratio_threshold = txt_ratio_threshold
        self.reg_domain_rate_threshold = reg_domain_rate_threshold
        self.min_confidence = min_confidence
        # Clean hook for Milestone 7 Random Forest DGA model integration
        self.dga_model_scorer = dga_model_scorer
        if dga_model_scorer is not None:
            self.model_version = "0.2.0-rf+lexical"

    def update(self, window: WindowFeatures) -> list[Alert]:
        if window.scope != "src" or window.window_type != "tumbling_5s":
            return []
        if window.dns_query_count < self.min_queries:
            return []

        entropy_hit = (
            window.dns_mean_entropy >= self.mean_entropy_threshold
            or window.dns_max_entropy >= self.max_entropy_threshold
        )
        dga_hits = 0
        if entropy_hit:
            dga_hits += 1
        if window.dns_mean_ngram_score >= self.ngram_threshold:
            dga_hits += 1
        if window.dns_max_digit_ratio >= self.digit_ratio_threshold:
            dga_hits += 1
        if (
            window.dns_nxdomain_rate is not None
            and window.dns_nxdomain_rate >= self.nxdomain_rate_threshold
        ):
            dga_hits += 1

        tunnel_hits = 0
        if window.dns_max_label_len >= self.label_len_threshold:
            tunnel_hits += 1
        if window.dns_max_subdomain_depth >= self.subdomain_depth_threshold:
            tunnel_hits += 1
        if window.dns_txt_null_any_ratio >= self.txt_ratio_threshold:
            tunnel_hits += 1
        if window.dns_max_queries_per_reg_domain >= self.reg_domain_rate_threshold:
            tunnel_hits += 1

        ml_prob: float | None = None
        if self.dga_model_scorer is not None and window.dns_qnames_sample:
            ml_prob = self.dga_model_scorer(window.dns_qnames_sample)

        is_dga = dga_hits >= 2 or (ml_prob is not None and ml_prob >= 0.70)
        is_tunnel = tunnel_hits >= 2
        if not (is_dga or is_tunnel):
            return []

        evidence: list[EvidenceItem] = []
        signals: list[WeightedSignal] = []

        if entropy_hit:
            evidence.append(
                EvidenceItem(
                    feature="dns_max_entropy",
                    value=round(window.dns_max_entropy, 3),
                    threshold=self.max_entropy_threshold,
                    description="High Shannon entropy of queried domain label",
                    evidence_level="indicator",
                )
            )

        if window.dns_mean_ngram_score >= self.ngram_threshold:
            evidence.append(
                EvidenceItem(
                    feature="dns_mean_ngram_score",
                    value=round(window.dns_mean_ngram_score, 3),
                    threshold=self.ngram_threshold,
                    description="High fraction of uncommon character bigrams in query labels",
                    evidence_level="indicator",
                )
            )

        if window.dns_max_label_len >= self.label_len_threshold:
            evidence.append(
                EvidenceItem(
                    feature="dns_max_label_len",
                    value=window.dns_max_label_len,
                    threshold=self.label_len_threshold,
                    description="Abnormally long DNS label consistent with encoded tunnel payload",
                    evidence_level="observed",
                )
            )
        if window.dns_txt_null_any_ratio >= self.txt_ratio_threshold:
            evidence.append(
                EvidenceItem(
                    feature="dns_txt_null_any_ratio",
                    value=round(window.dns_txt_null_any_ratio, 3),
                    threshold=self.txt_ratio_threshold,
                    description="Elevated TXT/NULL/ANY DNS record query ratio",
                    evidence_level="observed",
                )
            )
        if window.dns_max_queries_per_reg_domain >= self.reg_domain_rate_threshold:
            evidence.append(
                EvidenceItem(
                    feature="dns_max_queries_per_reg_domain",
                    value=window.dns_max_queries_per_reg_domain,
                    threshold=self.reg_domain_rate_threshold,
                    description="High query burst toward a single registered domain",
                    evidence_level="observed",
                )
            )
        if window.dns_max_digit_ratio >= self.digit_ratio_threshold:
            evidence.append(
                EvidenceItem(
                    feature="dns_max_digit_ratio",
                    value=round(window.dns_max_digit_ratio, 3),
                    threshold=self.digit_ratio_threshold,
                    description="Elevated digit ratio in queried labels",
                    evidence_level="indicator",
                )
            )

        if is_dga:
            signals.append(
                WeightedSignal("lexical_entropy", 0.35, min(1.0, window.dns_max_entropy / 4.2))
            )
            signals.append(
                WeightedSignal("ngram_anomaly", 0.25, min(1.0, window.dns_mean_ngram_score))
            )
            signals.append(
                WeightedSignal(
                    "digit_ratio",
                    0.15,
                    min(1.0, window.dns_max_digit_ratio / max(self.digit_ratio_threshold, 1e-6)),
                )
            )
            if ml_prob is not None:
                signals.append(WeightedSignal("dga_rf_probability", 0.25, ml_prob))

        if is_tunnel:
            tunnel_strength = min(
                1.0,
                max(
                    window.dns_txt_null_any_ratio,
                    window.dns_max_label_len / max(float(self.label_len_threshold) * 1.5, 1.0),
                    window.dns_max_queries_per_reg_domain
                    / max(float(self.reg_domain_rate_threshold) * 1.5, 1.0),
                ),
            )
            signals.append(WeightedSignal("tunnel_indicators", 0.55, tunnel_strength))
            signals.append(
                WeightedSignal("lexical_entropy", 0.20, min(1.0, window.dns_max_entropy / 4.2))
            )

        missing_discounts: dict[str, float] = {}
        visibility_notes: list[str] = []
        if window.dns_responses_seen and window.dns_nxdomain_rate is not None:
            if window.dns_nxdomain_rate >= self.nxdomain_rate_threshold:
                evidence.append(
                    EvidenceItem(
                        feature="dns_nxdomain_rate",
                        value=round(window.dns_nxdomain_rate, 3),
                        threshold=self.nxdomain_rate_threshold,
                        description="High NXDOMAIN failure rate across observed DNS responses",
                        evidence_level="observed",
                    )
                )
            signals.append(
                WeightedSignal("nxdomain_rate", 0.25, min(1.0, window.dns_nxdomain_rate))
            )
        else:
            missing_discounts["dns_responses"] = 0.15
            visibility_notes.append(
                "DNS resolver responses (NXDOMAIN/NOERROR) were not observed in one-way "
                "capture; NXDOMAIN rate unavailable."
            )
            signals.append(WeightedSignal("nxdomain_rate", 0.25, 0.5))

        if ml_prob is not None:
            evidence.append(
                EvidenceItem(
                    feature="dga_rf_probability",
                    value=round(ml_prob, 4),
                    threshold=0.70,
                    description="Random Forest lexical DGA classifier probability",
                    evidence_level="inferred",
                )
            )

        if is_dga and is_tunnel:
            subtype = "DGA and DNS tunnelling"
        elif is_tunnel:
            subtype = "DNS tunnelling"
        else:
            subtype = "DGA domain generation"

        severity: Severity = (
            "high"
            if (window.dns_query_count >= 20 or window.dns_max_label_len >= 40)
            else "medium"
        )
        sample_str = ", ".join(window.dns_suspicious_qnames[:3]) or "N/A"

        alert = build_alert(
            window=window,
            detector_name=self.name,
            model_version=self.model_version,
            threat_class=self.threat_class,
            protocol="UDP",
            severity=severity,
            signals=signals,
            missing_discounts=missing_discounts,
            evidence=evidence,
            explanation=(
                f"Detected {subtype} activity from {window.src_ip} "
                f"({window.dns_query_count} DNS queries; sample: {sample_str})."
            ),
            recommended_steps=[
                f"Isolate and inspect host {window.src_ip} for DGA-based malware "
                "or DNS C2/exfiltration tools.",
                "Audit recursive DNS logs for NXDOMAIN spikes and high-volume TXT/NULL queries.",
            ],
            visibility_notes=visibility_notes,
            ctx=self.ctx,
            src_ip=window.src_ip,
            dst_port=53,
        )
        return [alert] if alert.confidence >= self.min_confidence else []
