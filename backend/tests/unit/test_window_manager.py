"""Unit and replay-invariance tests for event-time WindowManager and feature extractors."""

from __future__ import annotations

import dataclasses
from pathlib import Path

from scripts.pcap_writer import StreamingPcapWriter, build_eth_ipv4_tcp_frame

from app.features.extractors import (
    compute_iat_and_periodicity,
    dns_lexical_features,
)
from app.flows.table import FlowRecord, FlowTable
from app.ingest.pcap_source import PcapReplaySource
from app.ingest.pipeline import StreamingPipeline
from app.schemas.packet import TH_ACK, TH_SYN, DnsMetadata, ParsedPacket
from app.schemas.window import WindowFeatures
from app.windows.manager import WindowManager


def _comparable_window_tuple(wf: WindowFeatures) -> dict[str, object]:
    """Return WindowFeatures fields excluding wall-clock ingest_ts."""
    d = dataclasses.asdict(wf)
    d.pop("last_packet_ingest_ts", None)
    return d


def test_window_manager_tumbling_and_sliding_and_eviction() -> None:
    wm = WindowManager(tumbling_sec=5.0, sliding_sec=60.0, max_keys_per_scope=3)

    emitted: list[WindowFeatures] = []
    # Send packets across 3 distinct 5s buckets (0..5, 5..10, 10..15) with 4 sources
    for i in range(4):
        pkt = ParsedPacket(
            ts=1.0 + i * 0.5,
            src_ip=f"10.0.0.{i + 1}",
            dst_ip="192.168.1.10",
            src_port=1000 + i,
            dst_port=80,
            proto="TCP",
            length=64,
            ttl=64,
            tcp_flags=TH_SYN,
        )
        emitted.extend(wm.update(pkt))

    # Advance into bucket [5, 10)
    emitted.extend(
        wm.update(
            ParsedPacket(
                ts=6.0,
                src_ip="10.0.0.1",
                dst_ip="192.168.1.10",
                src_port=1000,
                dst_port=80,
                proto="TCP",
                length=64,
                ttl=64,
                tcp_flags=TH_ACK,
            )
        )
    )
    emitted.extend(wm.flush())

    assert wm.scope_evictions >= 1  # 4 distinct src_ips in bucket 0 with max_keys_per_scope=3
    tumbling = [w for w in emitted if w.window_type == "tumbling_5s"]
    sliding = [w for w in emitted if w.window_type == "sliding_60s"]
    assert len(tumbling) > 0 and len(sliding) > 0

    scopes = {w.scope for w in tumbling}
    assert scopes == {"global", "src", "dst", "pair_port"}

    # Check sliding window at end [0, 10) aggregates both buckets for global scope
    global_sliding = [w for w in sliding if w.scope == "global"]
    assert global_sliding[-1].packet_count == 5


def test_feature_extractors_dns_and_periodicity() -> None:
    benign = dns_lexical_features("www.wikipedia.org")
    dga = dns_lexical_features("x9q7z4k2m8p5v3w1.bad-domain.com")
    assert float(dga["entropy"]) > float(benign["entropy"])
    assert float(dga["digit_ratio"]) > float(benign["digit_ratio"])

    # Periodic arrivals every 2.0s with small jitter
    ts = [100.0 + i * 2.0 + (0.05 if i % 2 == 0 else -0.05) for i in range(12)]
    p_stats = compute_iat_and_periodicity(ts)
    assert float(p_stats["iat_cv"] or 0.0) < 0.1
    assert float(p_stats["periodicity_score"] or 0.0) > 0.6


async def test_identical_windows_across_1x_10x_max_replay_speeds(tmp_path: Path) -> None:
    """Prove WindowManager uses event time only: 1x, 10x, max emit identical windows."""
    pcap_path = tmp_path / "speed_invariance.pcap"
    f_syn = build_eth_ipv4_tcp_frame("10.0.0.1", "10.0.0.2", 5001, 443, flags=TH_SYN)
    f_ack = build_eth_ipv4_tcp_frame("10.0.0.2", "10.0.0.1", 443, 5001, flags=TH_ACK)

    # Total capture span ~0.4s across two 5s-aligned timestamps (4.8s -> 5.2s)
    with StreamingPcapWriter(pcap_path) as writer:
        writer.write_packet(4.80, f_syn)
        writer.write_packet(4.90, f_ack)
        writer.write_packet(5.10, f_syn)
        writer.write_packet(5.20, f_ack)

    async def _run_at_speed(speed: str) -> list[dict[str, object]]:
        wm = WindowManager(tumbling_sec=5.0, sliding_sec=60.0)
        flow_table = FlowTable()
        windows: list[WindowFeatures] = []

        def _on_flow(pkt: ParsedPacket, flow: FlowRecord) -> None:
            windows.extend(wm.update(pkt, flow))

        pipeline = StreamingPipeline(
            PcapReplaySource(
                pcap_path,
                speed=speed,  # type: ignore[arg-type]
            ),
            flow_table=flow_table,
            queue_maxsize=64,
            on_flow=_on_flow,
        )
        await pipeline.run()
        windows.extend(wm.flush())
        return [_comparable_window_tuple(w) for w in windows]

    win_max = await _run_at_speed("max")
    win_10x = await _run_at_speed("10x")
    win_1x = await _run_at_speed("1x")

    assert len(win_max) > 0
    assert win_max == win_10x == win_1x


def test_dns_features_in_window_manager() -> None:
    wm = WindowManager()
    wm.update(
        ParsedPacket(
            ts=1.0,
            src_ip="10.0.0.50",
            dst_ip="8.8.8.8",
            src_port=50000,
            dst_port=53,
            proto="UDP",
            length=90,
            ttl=64,
            dns=DnsMetadata(qname="a9x8z7q6k5m4.example.net", qtype=16, is_response=False),
        )
    )
    windows = wm.flush()
    src_win = next(w for w in windows if w.window_type == "tumbling_5s" and w.scope == "src")
    assert src_win.dns_query_count == 1
    assert src_win.dns_txt_null_any_count == 1
    assert src_win.dns_responses_seen is False
    assert src_win.dns_nxdomain_rate is None
    assert src_win.dns_max_entropy > 3.0
