"""Unit tests for streaming EWMA adaptive baselines and warm-up handling."""

from __future__ import annotations

from app.features.ewma import BaselineTracker, EwmaSeries, ip_to_subnet


def test_ewma_warmup_suppresses_zscore_until_ready() -> None:
    series = EwmaSeries(alpha=0.2, warmup_samples=5)
    for val in (10.0, 11.0, 9.0, 10.5, 10.0):
        _, z, warmed = series.observe(val)
        assert warmed is False
        assert z == 0.0

    # 6th observation is after warm-up: spike should yield large positive z-score
    mean_before, z_spike, warmed_after = series.observe(50.0)
    assert warmed_after is True
    assert 9.0 <= mean_before <= 11.0
    assert z_spike > 5.0


def test_baseline_tracker_host_subnet_and_eviction() -> None:
    tracker = BaselineTracker(alpha=0.25, warmup_samples=3, max_hosts=2, max_subnets=2)

    assert ip_to_subnet("192.168.10.42") == "192.168.10.0/24"
    assert ip_to_subnet("2001:db8:1:2::99") == "2001:db8:1:2::/64"

    for _ in range(3):
        res = tracker.observe_host("10.0.1.5", pps=20.0, bps=16000.0, byte_ratio=1.2)
        assert res["warmed_up"] is False
        assert res["pps_zscore"] == 0.0

    res4 = tracker.observe_host("10.0.1.5", pps=200.0, bps=160000.0, byte_ratio=15.0)
    assert res4["warmed_up"] is True
    assert float(res4["pps_zscore"]) > 3.0
    assert float(res4["ratio_zscore"]) > 3.0
    assert float(res4["subnet_pps_zscore"]) > 3.0

    # Trigger LRU eviction on max_hosts=2
    tracker.observe_host("10.0.2.5", pps=10.0, bps=8000.0)
    tracker.observe_host("10.0.3.5", pps=10.0, bps=8000.0)
    assert len(tracker.host_pps) == 2
    assert tracker.host_pps.evictions == 1
