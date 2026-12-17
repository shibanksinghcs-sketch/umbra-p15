"""Streaming adaptive EWMA baselines per host and per subnet with warm-up handling."""

from __future__ import annotations

import ipaddress
import math
from collections import OrderedDict
from dataclasses import dataclass


@dataclass(slots=True)
class EwmaSeries:
    """Exponentially weighted moving average and variance for a single metric series."""

    alpha: float = 0.2
    warmup_samples: int = 5
    min_stddev: float = 1e-6

    count: int = 0
    mean: float = 0.0
    variance: float = 0.0

    @property
    def warmed_up(self) -> bool:
        return self.count >= self.warmup_samples

    @property
    def stddev(self) -> float:
        return max(math.sqrt(max(0.0, self.variance)), self.min_stddev)

    def zscore(self, value: float) -> float:
        """Compute z-score against current baseline without mutating state."""
        if not self.warmed_up:
            return 0.0
        return (value - self.mean) / self.stddev

    def observe(self, value: float) -> tuple[float, float, bool]:
        """Score value against prior baseline, then update EWMA state.

        Returns (prior_mean, z_score, was_warmed_up).
        """
        was_warmed = self.warmed_up
        prior_mean = self.mean
        z = self.zscore(value) if was_warmed else 0.0

        if self.count == 0:
            self.mean = value
            self.variance = 0.0
            self.count = 1
        else:
            diff = value - self.mean
            self.mean += self.alpha * diff
            self.variance = (1.0 - self.alpha) * (self.variance + self.alpha * diff * diff)
            self.count += 1

        return prior_mean, z, was_warmed


def ip_to_subnet(ip_str: str) -> str:
    """Map an IPv4 address to /24 or IPv6 address to /64 subnet string."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return ip_str
    if addr.version == 4:
        net4 = ipaddress.IPv4Network(f"{addr}/24", strict=False)
        return str(net4)
    net6 = ipaddress.IPv6Network(f"{addr}/64", strict=False)
    return str(net6)


class _BoundedSeriesMap:
    """LRU-bounded map of EwmaSeries."""

    def __init__(self, max_entries: int, alpha: float, warmup_samples: int) -> None:
        self.max_entries = max_entries
        self.alpha = alpha
        self.warmup_samples = warmup_samples
        self._map: OrderedDict[str, EwmaSeries] = OrderedDict()
        self.evictions = 0

    def __len__(self) -> int:
        return len(self._map)

    def observe(self, key: str, value: float) -> tuple[float, float, bool]:
        series = self._map.get(key)
        if series is None:
            if len(self._map) >= self.max_entries:
                self._map.popitem(last=False)
                self.evictions += 1
            series = EwmaSeries(alpha=self.alpha, warmup_samples=self.warmup_samples)
            self._map[key] = series
        else:
            self._map.move_to_end(key)
        return series.observe(value)

    def get(self, key: str) -> EwmaSeries | None:
        return self._map.get(key)


class BaselineTracker:
    """Per-host, per-subnet, and global EWMA baselines for volume and byte-ratio metrics."""

    def __init__(
        self,
        *,
        alpha: float = 0.2,
        warmup_samples: int = 5,
        sensitivity: float = 3.0,
        max_hosts: int = 10_000,
        max_subnets: int = 4_096,
    ) -> None:
        if not (0.0 < alpha <= 1.0):
            raise ValueError("alpha must be in (0, 1]")
        if warmup_samples < 1:
            raise ValueError("warmup_samples must be at least 1")
        if sensitivity <= 0.0:
            raise ValueError("sensitivity must be positive")

        self.alpha = alpha
        self.warmup_samples = warmup_samples
        self.sensitivity = sensitivity

        self.global_pps = EwmaSeries(alpha=alpha, warmup_samples=warmup_samples)
        self.global_bps = EwmaSeries(alpha=alpha, warmup_samples=warmup_samples)

        self.host_pps = _BoundedSeriesMap(max_hosts, alpha, warmup_samples)
        self.host_bps = _BoundedSeriesMap(max_hosts, alpha, warmup_samples)
        self.host_byte_ratio = _BoundedSeriesMap(max_hosts, alpha, warmup_samples)

        self.subnet_pps = _BoundedSeriesMap(max_subnets, alpha, warmup_samples)
        self.subnet_bps = _BoundedSeriesMap(max_subnets, alpha, warmup_samples)
        self.subnet_byte_ratio = _BoundedSeriesMap(max_subnets, alpha, warmup_samples)

    def observe_global(self, pps: float, bps: float) -> tuple[float, float, float, float, bool]:
        """Update global pps/bps baselines and return (pps_mean, pps_z, bps_mean, bps_z, warmed)."""
        pps_mean, pps_z, w1 = self.global_pps.observe(pps)
        bps_mean, bps_z, w2 = self.global_bps.observe(bps)
        return pps_mean, pps_z, bps_mean, bps_z, (w1 and w2)

    def observe_host(
        self,
        host_ip: str,
        pps: float,
        bps: float,
        byte_ratio: float | None = None,
    ) -> dict[str, float | bool | None]:
        """Update host and subnet EWMA baselines and return baseline comparison values."""
        pps_mean, pps_z, w1 = self.host_pps.observe(host_ip, pps)
        bps_mean, bps_z, w2 = self.host_bps.observe(host_ip, bps)

        subnet = ip_to_subnet(host_ip)
        _, sub_pps_z, _ = self.subnet_pps.observe(subnet, pps)
        self.subnet_bps.observe(subnet, bps)

        ratio_mean: float | None = None
        ratio_z = 0.0
        if byte_ratio is not None:
            r_mean, r_z, w_r = self.host_byte_ratio.observe(host_ip, byte_ratio)
            self.subnet_byte_ratio.observe(subnet, byte_ratio)
            if w_r:
                ratio_mean = r_mean
                ratio_z = r_z

        return {
            "warmed_up": (w1 and w2),
            "pps_mean": pps_mean if w1 else None,
            "pps_zscore": pps_z,
            "bps_mean": bps_mean if w2 else None,
            "bps_zscore": bps_z,
            "ratio_mean": ratio_mean,
            "ratio_zscore": ratio_z,
            "subnet_pps_zscore": sub_pps_z,
        }
