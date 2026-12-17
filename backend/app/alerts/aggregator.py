"""AlertAggregator: deduplication, evidence merging, cooldowns, and severity escalation."""

from __future__ import annotations

from app.schemas.alert import (
    Alert,
    EvidenceItem,
    Severity,
    summarize_evidence_levels,
)

_SEVERITY_RANK: dict[Severity, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
_RANK_TO_SEVERITY: dict[int, Severity] = {v: k for k, v in _SEVERITY_RANK.items()}


class AlertAggregator:
    """Deduplicate, merge evidence, suppress alert storms, and escalate severity."""

    def __init__(
        self,
        *,
        bucket_sec: float = 30.0,
        cooldown_sec: float = 30.0,
    ) -> None:
        if bucket_sec <= 0 or cooldown_sec < 0:
            raise ValueError("bucket_sec must be > 0 and cooldown_sec >= 0")
        self.bucket_sec = bucket_sec
        self.cooldown_sec = cooldown_sec

        # Active merged alerts keyed by (threat_class, src_ip, dst_ip, bucket)
        self._buckets: dict[tuple[str, str, str, int], Alert] = {}
        # Last emission capture timestamp per (threat_class, src_ip, dst_ip)
        self._last_emit_ts: dict[tuple[str, str, str], float] = {}
        # Hit counts per (threat_class, src_ip, dst_ip) for severity escalation
        self._hit_counts: dict[tuple[str, str, str], int] = {}
        self.suppressed_count = 0

    def process(self, alerts: list[Alert]) -> list[Alert]:
        """Process newly generated detector alerts and return non-suppressed alerts."""
        emitted: list[Alert] = []
        for alert in alerts:
            out = self.ingest_one(alert)
            if out is not None:
                emitted.append(out)
        return emitted

    def ingest_one(self, alert: Alert) -> Alert | None:
        """Merge or emit a single alert according to bucket and cooldown rules."""
        src_key = alert.src_ip or "*"
        dst_key = alert.dst_ip or "*"
        event_ts = alert.last_evidence_ts or alert.timestamp.timestamp()
        bucket_idx = int(event_ts // self.bucket_sec)

        entity_key = (alert.threat_class, src_key, dst_key)
        bucket_key = (alert.threat_class, src_key, dst_key, bucket_idx)

        self._hit_counts[entity_key] = self._hit_counts.get(entity_key, 0) + 1
        hits = self._hit_counts[entity_key]

        existing = self._buckets.get(bucket_key)
        if existing is not None:
            self._merge_into(existing, alert, hits)
            self.suppressed_count += 1
            return None

        last_ts = self._last_emit_ts.get(entity_key)
        if last_ts is not None and (event_ts - last_ts) < self.cooldown_sec:
            # Cooldown active: merge into most recent bucket if present and suppress storm emit
            prev_bucket = int(last_ts // self.bucket_sec)
            prev_key = (alert.threat_class, src_key, dst_key, prev_bucket)
            if prev_key in self._buckets:
                self._merge_into(self._buckets[prev_key], alert, hits)
            self.suppressed_count += 1
            return None

        # Escalate severity if sustained hits across multiple buckets
        if hits >= 4:
            alert = alert.model_copy(
                update={"severity": _escalate(alert.severity, 1)}
            )

        self._buckets[bucket_key] = alert
        self._last_emit_ts[entity_key] = event_ts
        return alert

    def active_alerts(self) -> list[Alert]:
        """Return all stored alerts (with merged evidence and escalated severities)."""
        return list(self._buckets.values())

    def get_bucket_alert(self, alert: Alert) -> Alert | None:
        """Return the active merged alert for the same entity and time bucket, if any."""
        src_key = alert.src_ip or "*"
        dst_key = alert.dst_ip or "*"
        event_ts = alert.last_evidence_ts or alert.timestamp.timestamp()
        bucket_idx = int(event_ts // self.bucket_sec)
        return self._buckets.get((alert.threat_class, src_key, dst_key, bucket_idx))

    def _merge_into(self, target: Alert, incoming: Alert, hits: int) -> None:
        # Merge flow_ids (capped at 100)
        merged_flows = list(target.flow_ids)
        seen_flows = set(merged_flows)
        for fid in incoming.flow_ids:
            if fid not in seen_flows and len(merged_flows) < 100:
                seen_flows.add(fid)
                merged_flows.append(fid)
        target.flow_ids = merged_flows

        # Merge/update evidence items by feature name (keep highest value/newest)
        ev_by_feat: dict[str, EvidenceItem] = {e.feature: e for e in target.evidence}
        for item in incoming.evidence:
            ev_by_feat[item.feature] = item
        target.evidence = list(ev_by_feat.values())
        target.evidence_level_summary = summarize_evidence_levels(target.evidence)

        # Merge visibility notes
        notes = list(target.visibility_notes)
        for note in incoming.visibility_notes:
            if note not in notes:
                notes.append(note)
        target.visibility_notes = notes

        # Update confidence and timeline bounds
        if incoming.confidence > target.confidence:
            target.confidence = incoming.confidence
            target.confidence_breakdown = dict(incoming.confidence_breakdown)

        if incoming.first_evidence_ts is not None and (
            target.first_evidence_ts is None
            or incoming.first_evidence_ts < target.first_evidence_ts
        ):
            target.first_evidence_ts = incoming.first_evidence_ts
        if incoming.last_evidence_ts is not None and (
            target.last_evidence_ts is None
            or incoming.last_evidence_ts > target.last_evidence_ts
        ):
            target.last_evidence_ts = incoming.last_evidence_ts

        # Escalate severity as evidence grows
        new_sev = incoming.severity
        if _SEVERITY_RANK[new_sev] > _SEVERITY_RANK[target.severity]:
            target.severity = new_sev
        if hits >= 3:
            target.severity = _escalate(target.severity, 1)


def _escalate(sev: Severity, steps: int) -> Severity:
    rank = min(4, _SEVERITY_RANK[sev] + steps)
    return _RANK_TO_SEVERITY[rank]
