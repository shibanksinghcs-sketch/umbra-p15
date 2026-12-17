"""Unit tests for directional FlowTable timeouts, LRU eviction, reverse_seen, and stats."""

from __future__ import annotations

import pytest

from app.flows.table import FlowTable
from app.schemas.packet import TH_ACK, TH_SYN, ParsedPacket


def _pkt(
    ts: float,
    src: str = "10.0.0.1",
    dst: str = "10.0.0.2",
    sport: int = 12345,
    dport: int = 443,
    proto: str = "TCP",
    length: int = 64,
    flags: int | None = TH_SYN,
) -> ParsedPacket:
    return ParsedPacket(
        ts=ts,
        src_ip=src,
        dst_ip=dst,
        src_port=sport,
        dst_port=dport,
        proto=proto,
        length=length,
        ttl=64,
        tcp_flags=flags,
        ip_version=4,
    )


def test_directional_keys_and_reverse_seen() -> None:
    table = FlowTable(idle_timeout=30.0, active_timeout=120.0, max_flows=100)
    fwd = table.update(_pkt(10.0, "10.0.0.1", "10.0.0.2", 5000, 80, flags=TH_SYN))
    assert len(table) == 1
    assert fwd.reverse_seen is False

    rev = table.update(_pkt(10.2, "10.0.0.2", "10.0.0.1", 80, 5000, flags=TH_SYN | TH_ACK))
    assert len(table) == 2
    assert fwd.key != rev.key
    assert fwd.reverse_seen is True
    assert rev.reverse_seen is True


def test_idle_and_active_timeouts() -> None:
    table = FlowTable(idle_timeout=10.0, active_timeout=25.0, max_flows=100)
    f1 = table.update(_pkt(100.0))
    f1_id = f1.flow_id

    # Within idle and active timeouts -> same flow
    f1_same = table.update(_pkt(108.0))
    assert f1_same.flow_id == f1_id
    assert f1_same.packets == 2

    # Exceeds idle timeout (120.0 - 108.0 = 12 > 10) -> retired, new flow created
    f2 = table.update(_pkt(120.0))
    assert f2.flow_id != f1_id
    assert table.idle_expirations == 1

    # Keep active every 8s until active_timeout (25s) reached
    table.update(_pkt(128.0))
    table.update(_pkt(136.0))
    table.update(_pkt(144.0))
    f3 = table.update(_pkt(146.0))  # 146 - 120 = 26 >= 25
    assert f3.flow_id != f2.flow_id
    assert table.active_expirations == 1


def test_lru_eviction_and_counter() -> None:
    table = FlowTable(idle_timeout=30.0, active_timeout=120.0, max_flows=2)
    f1 = table.update(_pkt(1.0, sport=1001))
    f2 = table.update(_pkt(2.0, sport=1002))
    # Touch f1 so f2 becomes least recently used
    table.update(_pkt(3.0, sport=1001))
    f3 = table.update(_pkt(4.0, sport=1003))

    assert len(table) == 2
    assert table.evictions == 1
    assert table.get(f1.key) is not None
    assert table.get(f2.key) is None
    assert table.get(f3.key) is not None


def test_packet_sequence_limit_and_iat_stats() -> None:
    table = FlowTable(sequence_limit=20)
    timestamps = [0.0, 0.1, 0.3, 0.4]
    for i, ts in enumerate(timestamps):
        flow = table.update(_pkt(ts, length=60 + i))
    assert flow.packets == 4
    assert flow.iat_stats.count == 3
    assert flow.iat_stats.min_iat == pytest.approx(0.1)
    assert flow.iat_stats.max_iat == pytest.approx(0.2)
    assert flow.iat_stats.mean_iat == pytest.approx((0.1 + 0.2 + 0.1) / 3.0)
    assert flow.iat_stats.stddev > 0.0

    for j in range(25):
        flow = table.update(_pkt(1.0 + j * 0.01, length=100 + j))
    assert len(flow.packet_sequence) == 20
    assert flow.packet_sequence[0] == (1, 60)
