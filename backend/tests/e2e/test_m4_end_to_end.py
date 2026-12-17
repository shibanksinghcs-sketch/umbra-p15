"""End-to-end Milestone 4 tests: synthetic PCAPs -> StreamingPipeline -> P1-P4 -> manifests."""

from __future__ import annotations

import json
from pathlib import Path

from scripts.gen_traffic import SCENARIO_NAMES, generate_all

from app.alerts.aggregator import AlertAggregator
from app.core.config import Settings
from app.detectors.base import DetectorContext
from app.detectors.registry import DetectorRegistry, build_default_registry
from app.flows.table import FlowRecord, FlowTable
from app.ingest.pcap_source import PcapReplaySource
from app.ingest.pipeline import StreamingPipeline
from app.schemas.alert import Alert
from app.schemas.packet import ParsedPacket
from app.windows.manager import WindowManager


async def test_e2e_synthetic_scenarios_match_manifests(tmp_path: Path) -> None:
    generated = generate_all(tmp_path, seed=42)
    assert len(generated) == len(SCENARIO_NAMES)

    for pcap_path, manifest_path in generated:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected_classes = set(manifest["expected_threat_classes"])

        wm = WindowManager(tumbling_sec=5.0, sliding_sec=60.0)
        ctx = DetectorContext(session_id=f"e2e-{manifest['scenario']}", data_origin="SYNTHETIC")
        registry = build_default_registry(
            Settings(
                detectors_enabled=[
                    "ddos",
                    "scanning",
                    "beaconing",
                    "dga_dns",
                    "exfiltration",
                    "encrypted_malware",
                ]
            ),
            ctx=ctx,
        )
        aggregator = AlertAggregator(bucket_sec=30.0, cooldown_sec=30.0)
        emitted: list[Alert] = []

        def _on_flow(
            pkt: ParsedPacket,
            flow: FlowRecord,
            _wm: WindowManager = wm,
            _reg: DetectorRegistry = registry,
            _agg: AlertAggregator = aggregator,
            _out: list[Alert] = emitted,
        ) -> None:
            for win in _wm.update(pkt, flow):
                raw_alerts = _reg.evaluate(win)
                _out.extend(_agg.process(raw_alerts))

        pipeline = StreamingPipeline(
            PcapReplaySource(pcap_path, speed="max"),
            flow_table=FlowTable(),
            queue_maxsize=256,
            on_flow=_on_flow,
        )
        metrics = await pipeline.run()
        assert metrics.packets_parsed == manifest["packet_count"]

        for win in wm.flush():
            emitted.extend(aggregator.process(registry.evaluate(win)))

        detected_classes = {a.threat_class for a in aggregator.active_alerts()}
        assert detected_classes == expected_classes, (
            f"Scenario {manifest['scenario']}: expected {expected_classes}, got {detected_classes}"
        )

        # Validate every emitted alert against Pydantic Alert schema & R3/D1/D2 invariants
        for alert in aggregator.active_alerts():
            validated = Alert.model_validate(alert.model_dump())
            assert validated.data_origin == "SYNTHETIC"
            assert validated.detection_latency_ms >= 0.0
            assert 0.0 <= validated.confidence <= 1.0
            assert validated.first_evidence_ts is not None
            assert validated.last_evidence_ts is not None
            assert validated.first_evidence_ts <= validated.last_evidence_ts
            assert "final_confidence" in validated.confidence_breakdown
