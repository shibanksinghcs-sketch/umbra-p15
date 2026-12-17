"""Streaming memory test: replay a capture larger than the RSS growth bound."""

from __future__ import annotations

import gc
from pathlib import Path

import psutil
from scripts.pcap_writer import StreamingPcapWriter, build_eth_ipv4_tcp_frame

from app.flows.table import FlowTable
from app.ingest.pcap_source import PcapReplaySource
from app.ingest.pipeline import StreamingPipeline


async def test_streaming_replay_bounded_memory(tmp_path: Path) -> None:
    """Replay a >60 MB capture lazily and assert peak RSS growth stays under 30 MB."""
    pcap_path = tmp_path / "large_stream.pcap"
    payload = b"X" * 100
    frames = [
        build_eth_ipv4_tcp_frame(
            f"10.0.{i % 16}.{(i // 16) % 250 + 1}",
            "192.168.1.10",
            1024 + (i % 500),
            443,
            payload=payload,
        )
        for i in range(64)
    ]

    packet_count = 400_000  # 400k * (16 + 154) = ~68 MB on disk
    with StreamingPcapWriter(pcap_path) as writer:
        for idx in range(packet_count):
            writer.write_packet(idx * 0.0001, frames[idx & 63])

    file_size_mb = pcap_path.stat().st_size / (1024 * 1024)
    assert file_size_mb > 60.0

    gc.collect()
    proc = psutil.Process()
    baseline_rss = proc.memory_info().rss
    peak_rss = baseline_rss

    def _sample_rss(_pkt: object, _flow: object) -> None:
        nonlocal peak_rss
        # Sample periodically to avoid syscall overhead on every packet
        if (
            flow_table.total_flows_created % 100 == 0
            or pipeline.metrics.packets_processed % 10_000 == 0
        ):
            rss = proc.memory_info().rss
            if rss > peak_rss:
                peak_rss = rss

    flow_table = FlowTable(max_flows=500, idle_timeout=30.0, active_timeout=120.0)
    pipeline = StreamingPipeline(
        PcapReplaySource(pcap_path, speed="max"),
        flow_table=flow_table,
        queue_maxsize=256,
        drop_on_full=False,
        on_flow=_sample_rss,
    )
    metrics = await pipeline.run()
    end_rss = proc.memory_info().rss
    peak_rss = max(peak_rss, end_rss)

    rss_growth_mb = (peak_rss - baseline_rss) / (1024 * 1024)
    assert metrics.packets_parsed == packet_count
    assert metrics.packets_processed == packet_count
    assert len(flow_table) <= 500
    assert rss_growth_mb < 30.0, (
        f"Streaming RSS growth {rss_growth_mb:.2f} MB exceeded 30 MB bound "
        f"for {file_size_mb:.2f} MB PCAP"
    )
