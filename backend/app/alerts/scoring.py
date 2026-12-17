"""Visibility-aware confidence scoring (Differentiator D1)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class WeightedSignal:
    """One weighted contribution to raw confidence score."""

    name: str
    weight: float
    strength: float  # normalized in [0.0, 1.0]


def compute_visibility_confidence(
    signals: list[WeightedSignal],
    *,
    missing_evidence_discounts: dict[str, float] | None = None,
    extra_penalty: float = 0.0,
    min_visibility_factor: float = 0.55,
) -> tuple[float, dict[str, float]]:
    """Compute final confidence in [0, 1] with visibility discounting and breakdown.

    raw_score = sum(w_i * s_i) / sum(w_i)
    visibility_factor = max(min_visibility_factor, 1.0 - sum(discounts) - extra_penalty)
    final = clamp(raw_score * visibility_factor, 0.0, 1.0)
    """
    total_w = sum(max(0.0, s.weight) for s in signals)
    if total_w <= 0.0:
        return 0.0, {"raw_score": 0.0, "visibility_factor": 1.0, "final_confidence": 0.0}

    weighted_sum = sum(
        max(0.0, s.weight) * min(1.0, max(0.0, s.strength)) for s in signals
    )
    raw_score = weighted_sum / total_w

    discounts = missing_evidence_discounts or {}
    total_discount = sum(max(0.0, d) for d in discounts.values())
    visibility_factor = max(min_visibility_factor, 1.0 - total_discount)
    visibility_factor = min(1.0, visibility_factor)

    penalized_score = max(0.0, raw_score * visibility_factor - max(0.0, extra_penalty))
    final_conf = round(min(1.0, penalized_score), 4)

    breakdown: dict[str, float] = {
        "raw_score": round(raw_score, 4),
        "visibility_factor": round(visibility_factor, 4),
        "visibility_discount": round(1.0 - visibility_factor, 4),
        "extra_penalty": round(max(0.0, extra_penalty), 4),
        "final_confidence": final_conf,
    }
    for sig in signals:
        breakdown[f"signal:{sig.name}"] = round(
            (max(0.0, sig.weight) / total_w) * min(1.0, max(0.0, sig.strength)), 4
        )
    return final_conf, breakdown
