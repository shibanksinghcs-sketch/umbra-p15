"""Optional Random Forest DGA lexical scorer loaded offline from joblib."""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from app.features.extractors import DGA_ML_FEATURE_NAMES, extract_dga_ml_features

logger = logging.getLogger(__name__)


class DgaRandomForestScorer:
    """Score a window's sampled DNS query names using a trained scikit-learn classifier."""

    def __init__(self, model: Any, *, top_k: int = 3) -> None:
        self.model = model
        self.top_k = max(1, top_k)

    def __call__(self, qnames: tuple[str, ...]) -> float:
        cleaned = [q for q in qnames if q and q.strip(".")]
        if not cleaned:
            return 0.0
        features = np.asarray([extract_dga_ml_features(q) for q in cleaned], dtype=np.float64)
        proba = self.model.predict_proba(features)
        # Expect positive class (DGA = 1) probability at column 1 when binary classes [0, 1] exist
        classes = list(getattr(self.model, "classes_", [0, 1]))
        pos_idx = classes.index(1) if 1 in classes else min(1, proba.shape[1] - 1)
        scores = np.sort(proba[:, pos_idx])
        k = min(self.top_k, len(scores))
        return float(np.mean(scores[-k:]))


def load_dga_scorer(
    model_path: Path,
    *,
    enabled: bool,
) -> Callable[[tuple[str, ...]], float] | None:
    """Load DGA Random Forest artifact if enabled and present; return None otherwise."""
    if not enabled:
        return None
    if not model_path.exists():
        logger.info(
            "DGA ML scoring enabled but model artifact %s is missing; using rule-based fallback.",
            model_path,
        )
        return None
    try:
        payload = joblib.load(model_path)
    except Exception as exc:
        logger.warning(
            "Failed to load DGA model from %s (%s); falling back to rule-based scoring.",
            model_path,
            exc,
        )
        return None

    model = payload["model"] if isinstance(payload, dict) and "model" in payload else payload
    if isinstance(payload, dict) and "feature_names" in payload:
        expected = tuple(payload["feature_names"])
        if expected != DGA_ML_FEATURE_NAMES:
            logger.warning(
                "DGA model feature mismatch (%s != %s); falling back to rule-based scoring.",
                expected,
                DGA_ML_FEATURE_NAMES,
            )
            return None
    if not hasattr(model, "predict_proba"):
        logger.warning(
            "Loaded DGA artifact %s lacks predict_proba; using rule-based fallback.",
            model_path,
        )
        return None
    return DgaRandomForestScorer(model)
