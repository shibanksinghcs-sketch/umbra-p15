"""Detector registry supporting config-based enable/disable."""

from __future__ import annotations

from app.core.config import Settings
from app.detectors.base import Detector, DetectorContext
from app.detectors.beaconing import BeaconingDetector
from app.detectors.ddos import DdosDetector
from app.detectors.dga_dns import DgaDnsDetector
from app.detectors.dga_ml import load_dga_scorer
from app.detectors.encrypted_malware import EncryptedMalwareDetector
from app.detectors.exfiltration import ExfiltrationDetector
from app.detectors.scanning import ScanningDetector
from app.schemas.alert import Alert
from app.schemas.window import WindowFeatures


class DetectorRegistry:
    """Registry holding active Detector instances."""

    def __init__(self) -> None:
        self._detectors: dict[str, Detector] = {}

    def register(self, detector: Detector) -> None:
        self._detectors[detector.name] = detector

    def enabled_names(self) -> list[str]:
        return list(self._detectors.keys())

    def get(self, name: str) -> Detector | None:
        return self._detectors.get(name)

    def evaluate(self, window: WindowFeatures) -> list[Alert]:
        """Run all registered detectors against one WindowFeatures instance."""
        alerts: list[Alert] = []
        for detector in self._detectors.values():
            alerts.extend(detector.update(window))
        return alerts


def build_default_registry(
    settings: Settings | None = None,
    *,
    ctx: DetectorContext | None = None,
) -> DetectorRegistry:
    """Instantiate and register all implemented detectors enabled by configuration."""
    cfg = settings or Settings()
    context = ctx or DetectorContext()
    enabled = set(cfg.detectors_enabled)

    dga_scorer = load_dga_scorer(cfg.dga_model_path, enabled=cfg.dga_ml_enabled)
    available: dict[str, Detector] = {
        "ddos": DdosDetector(ctx=context),
        "scanning": ScanningDetector(ctx=context),
        "beaconing": BeaconingDetector(ctx=context),
        "dga_dns": DgaDnsDetector(ctx=context, dga_model_scorer=dga_scorer),
        "exfiltration": ExfiltrationDetector(ctx=context),
        "encrypted_malware": EncryptedMalwareDetector(ctx=context),
    }

    registry = DetectorRegistry()
    for name, detector in available.items():
        if name in enabled:
            registry.register(detector)
    return registry
