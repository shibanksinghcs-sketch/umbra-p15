"""Bounded directional 5-tuple FlowTable with timeouts, LRU eviction, and reverse tracking."""

from __future__ import annotations

import math
from collections import OrderedDict
from dataclasses import dataclass, field

from app.schemas.packet import (
    TH_ACK,
    TH_FIN,
    TH_PSH,
    TH_RST,
    TH_SYN,
    TH_URG,
    ParsedPacket,
)

FlowKey = tuple[str, int, str, int, str]

_FLAG_BITS: tuple[tuple[str, int], ...] = (
    ("FIN", TH_FIN),
    ("SYN", TH_SYN),
    ("RST", TH_RST),
    ("PSH", TH_PSH),
    ("ACK", TH_ACK),
    ("URG", TH_URG),
)


@dataclass(slots=True)
class InterArrivalStats:
    """Online inter-arrival statistics using Welford's algorithm (O(1) memory)."""

    count: int = 0
    min_iat: float | None = None
    max_iat: float | None = None
    mean_iat: float = 0.0
    _m2: float = 0.0

    def update(self, iat: float) -> None:
        val = max(0.0, iat)
        self.count += 1
        if self.min_iat is None or val < self.min_iat:
            self.min_iat = val
        if self.max_iat is None or val > self.max_iat:
            self.max_iat = val
        delta = val - self.mean_iat
        self.mean_iat += delta / self.count
        delta2 = val - self.mean_iat
        self._m2 += delta * delta2

    @property
    def variance(self) -> float:
        if self.count < 2:
            return 0.0
        return self._m2 / (self.count - 1)

    @property
    def stddev(self) -> float:
        return math.sqrt(self.variance)


@dataclass(slots=True)
class FlowRecord:
    """Directional flow state tracked by FlowTable."""

    key: FlowKey
    flow_id: str
    first_ts: float
    last_ts: float
    packets: int = 1
    bytes: int = 0
    tcp_flag_counts: dict[str, int] = field(
        default_factory=lambda: {name: 0 for name, _ in _FLAG_BITS}
    )
    iat_stats: InterArrivalStats = field(default_factory=InterArrivalStats)
    packet_sequence: list[tuple[int, int]] = field(default_factory=list)
    reverse_seen: bool = False


class FlowTable:
    """Bounded directional flow table with idle/active timeouts and LRU eviction."""

    def __init__(
        self,
        *,
        idle_timeout: float = 30.0,
        active_timeout: float = 120.0,
        max_flows: int = 100_000,
        sequence_limit: int = 20,
    ) -> None:
        if idle_timeout <= 0 or active_timeout <= 0:
            raise ValueError("Timeouts must be positive")
        if max_flows < 1:
            raise ValueError("max_flows must be at least 1")

        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self.max_flows = max_flows
        self.sequence_limit = sequence_limit

        self._flows: OrderedDict[FlowKey, FlowRecord] = OrderedDict()
        self._seq_counter = 0

        self.total_flows_created = 0
        self.evictions = 0
        self.idle_expirations = 0
        self.active_expirations = 0

    def __len__(self) -> int:
        return len(self._flows)

    @staticmethod
    def make_key(pkt: ParsedPacket) -> FlowKey:
        return (
            pkt.src_ip,
            pkt.src_port or 0,
            pkt.dst_ip,
            pkt.dst_port or 0,
            pkt.proto,
        )

    @staticmethod
    def reverse_key(key: FlowKey) -> FlowKey:
        src_ip, src_port, dst_ip, dst_port, proto = key
        return (dst_ip, dst_port, src_ip, src_port, proto)

    def get(self, key: FlowKey) -> FlowRecord | None:
        return self._flows.get(key)

    def active_flows(self) -> list[FlowRecord]:
        return list(self._flows.values())

    def update(self, pkt: ParsedPacket) -> FlowRecord:
        """Insert or update a directional flow record from a ParsedPacket."""
        key = self.make_key(pkt)
        existing = self._flows.get(key)

        if existing is not None:
            if (pkt.ts - existing.last_ts) > self.idle_timeout:
                del self._flows[key]
                self.idle_expirations += 1
                existing = None
            elif (pkt.ts - existing.first_ts) >= self.active_timeout:
                del self._flows[key]
                self.active_expirations += 1
                existing = None

        if existing is not None:
            existing.iat_stats.update(pkt.ts - existing.last_ts)
            existing.last_ts = pkt.ts
            existing.packets += 1
            existing.bytes += pkt.length
            if pkt.tcp_flags is not None:
                _accumulate_flags(existing.tcp_flag_counts, pkt.tcp_flags)
            if len(existing.packet_sequence) < self.sequence_limit:
                existing.packet_sequence.append((1, pkt.length))
            self._check_reverse(existing, pkt.ts)
            self._flows.move_to_end(key)
            return existing

        if len(self._flows) >= self.max_flows:
            self._flows.popitem(last=False)
            self.evictions += 1

        self._seq_counter += 1
        self.total_flows_created += 1
        flag_counts = {name: 0 for name, _ in _FLAG_BITS}
        if pkt.tcp_flags is not None:
            _accumulate_flags(flag_counts, pkt.tcp_flags)

        seq = [(1, pkt.length)] if self.sequence_limit > 0 else []
        record = FlowRecord(
            key=key,
            flow_id=f"flow-{self._seq_counter}",
            first_ts=pkt.ts,
            last_ts=pkt.ts,
            packets=1,
            bytes=pkt.length,
            tcp_flag_counts=flag_counts,
            packet_sequence=seq,
            reverse_seen=False,
        )
        self._check_reverse(record, pkt.ts)
        self._flows[key] = record
        return record

    def _check_reverse(self, record: FlowRecord, now_ts: float) -> None:
        rev_key = self.reverse_key(record.key)
        rev = self._flows.get(rev_key)
        if rev is not None and (now_ts - rev.last_ts) <= self.idle_timeout:
            record.reverse_seen = True
            rev.reverse_seen = True

    def expire_stale(self, now_ts: float) -> list[FlowRecord]:
        """Remove and return flows that exceeded idle or active timeouts."""
        expired: list[FlowRecord] = []
        to_delete: list[tuple[FlowKey, str]] = []
        for key, flow in self._flows.items():
            if (now_ts - flow.last_ts) > self.idle_timeout:
                to_delete.append((key, "idle"))
            elif (now_ts - flow.first_ts) >= self.active_timeout:
                to_delete.append((key, "active"))

        for key, reason in to_delete:
            flow = self._flows.pop(key)
            if reason == "idle":
                self.idle_expirations += 1
            else:
                self.active_expirations += 1
            expired.append(flow)
        return expired


def _accumulate_flags(counts: dict[str, int], flags: int) -> None:
    for name, bit in _FLAG_BITS:
        if flags & bit:
            counts[name] += 1
