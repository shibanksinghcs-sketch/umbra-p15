"""Integration tests for lazy pcap/pcapng replay, timing, pause/stop, and bounded queues."""

from __future__ import annotations

import asyncio
import struct
import time
from pathlib import Path

from scripts.pcap_writer import StreamingPcapWriter, build_eth_ipv4_tcp_frame

from app.flows.table import FlowTable
from app.ingest.base import InvalidCaptureError
from app.ingest.pcap_source import PcapReplaySource
from app.ingest.pipeline import StreamingPipeline
from app.schemas.packet import TH_ACK, TH_SYN


def _write_minimal_pcapng(path: Path, frames: list[tuple[float, bytes]]) -> None:
    """Write a valid little-endian PCAPNG file with SHB, IDB, and EPBs."""
    chunks: list[bytes] = []

    # Section Header Block (28 bytes)
    shb = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    chunks.append(shb)

    # Interface Description Block (20 bytes, DLT_EN10MB=1, default 1e-6 tsresol)
    idb = struct.pack("<IIHHII", 0x00000001, 20, 1, 0, 65535, 20)
    chunks.append(idb)

    for ts, frame in frames:
        ts_us = int(round(ts * 1_000_000))
        ts_high = (ts_us >> 32) & 0xFFFFFFFF
        ts_low = ts_us & 0xFFFFFFFF
        pad_len = (-len(frame)) & 3
        padded = frame + (b"\x00" * pad_len)
        blk_len = 28 + len(padded) + 4
        epb = (
            struct.pack("<IIIIIII", 0x00000006, blk_len, 0, ts_high, ts_low, len(frame), len(frame))
            + padded
            + struct.pack("<I", blk_len)
        )
        chunks.append(epb)

    path.write_bytes(b"".join(chunks))


async def test_pcap_and_pcapng_replay_and_flow_pipeline(tmp_path: Path) -> None:
    pcap_path = tmp_path / "sample.pcap"
    f1 = build_eth_ipv4_tcp_frame("10.0.0.1", "10.0.0.2", 1001, 80, flags=TH_SYN)
    f2 = build_eth_ipv4_tcp_frame("10.0.0.2", "10.0.0.1", 80, 1001, flags=TH_SYN | TH_ACK)

    with StreamingPcapWriter(pcap_path) as writer:
        writer.write_packet(100.0, f1)
        writer.write_packet(100.1, f2)

    pipeline = StreamingPipeline(
        PcapReplaySource(pcap_path, speed="max"),
        flow_table=FlowTable(),
        queue_maxsize=16,
    )
    metrics = await pipeline.run()
    assert metrics.packets_parsed == 2
    assert metrics.packets_processed == 2
    assert metrics.flows_active == 2
    flows = pipeline.flow_table.active_flows()
    assert all(flow.reverse_seen for flow in flows)

    pcapng_path = tmp_path / "sample.pcapng"
    _write_minimal_pcapng(pcapng_path, [(200.0, f1), (200.5, f2)])
    ng_pipeline = StreamingPipeline(
        PcapReplaySource(pcapng_path, speed="max"),
        flow_table=FlowTable(),
        queue_maxsize=16,
    )
    ng_metrics = await ng_pipeline.run()
    assert ng_metrics.packets_parsed == 2
    assert ng_metrics.packets_processed == 2


async def test_replay_1x_monotonic_timing_and_max_speed(tmp_path: Path) -> None:
    pcap_path = tmp_path / "timing.pcap"
    frame = build_eth_ipv4_tcp_frame("10.0.0.1", "10.0.0.2", 1111, 443)
    with StreamingPcapWriter(pcap_path) as writer:
        writer.write_packet(10.0, frame)
        writer.write_packet(10.18, frame)

    t0 = time.monotonic()
    pkts_1x = [pkt async for pkt in PcapReplaySource(pcap_path, speed="1x").packets()]
    elapsed_1x = time.monotonic() - t0
    assert len(pkts_1x) == 2
    assert elapsed_1x >= 0.14

    t1 = time.monotonic()
    pkts_max = [pkt async for pkt in PcapReplaySource(pcap_path, speed="max").packets()]
    elapsed_max = time.monotonic() - t1
    assert len(pkts_max) == 2
    assert elapsed_max < 0.1


async def test_pause_resume_and_stop(tmp_path: Path) -> None:
    pcap_path = tmp_path / "control.pcap"
    frame = build_eth_ipv4_tcp_frame("10.0.0.1", "10.0.0.2", 2222, 443)
    with StreamingPcapWriter(pcap_path) as writer:
        for i in range(6):
            writer.write_packet(float(i), frame)

    source = PcapReplaySource(pcap_path, speed="max")
    received = 0
    async for _pkt in source.packets():
        received += 1
        if received == 2:
            source.pause()
            assert source.is_paused
            asyncio.get_running_loop().call_later(0.05, source.resume)
        elif received == 4:
            source.stop()
            break

    assert received == 4
    assert source.is_stopped


async def test_backpressure_and_drop_modes(tmp_path: Path) -> None:
    pcap_path = tmp_path / "queue.pcap"
    frame = build_eth_ipv4_tcp_frame("10.0.0.1", "10.0.0.2", 3333, 80)
    with StreamingPcapWriter(pcap_path) as writer:
        for i in range(40):
            writer.write_packet(float(i) * 0.001, frame)

    # Replay mode (drop_on_full=False) -> backpressure events counted, 0 drops
    def _tiny_work(_pkt: object, _flow: object) -> None:
        time.sleep(0.001)

    bp_pipeline = StreamingPipeline(
        PcapReplaySource(pcap_path, speed="max"),
        queue_maxsize=2,
        drop_on_full=False,
        on_flow=_tiny_work,
    )
    bp_metrics = await bp_pipeline.run()
    assert bp_metrics.packets_processed == 40
    assert bp_metrics.dropped_packets == 0
    assert bp_metrics.backpressure_events > 0

    # Live drop mode (drop_on_full=True) with zero consumer yield until producer fills queue
    drop_pipeline = StreamingPipeline(
        PcapReplaySource(pcap_path, speed="max"),
        queue_maxsize=1,
        drop_on_full=True,
    )
    drop_metrics = await drop_pipeline.run()
    assert drop_metrics.packets_enqueued + drop_metrics.dropped_packets == 40
    assert drop_metrics.dropped_packets > 0


async def test_corrupt_capture_header_raises_invalid_capture(tmp_path: Path) -> None:
    bad_file = tmp_path / "corrupt.pcap"
    bad_file.write_bytes(b"NOT_A_PCAP_FILE")
    src = PcapReplaySource(bad_file, speed="max")
    try:
        async for _ in src.packets():
            pass
    except InvalidCaptureError:
        return
    raise AssertionError("Expected InvalidCaptureError for corrupt capture header")


async def test_pcapng_nanosecond_if_tsresol(tmp_path: Path) -> None:
    """Confirm PCAPNG IDB option if_tsresol=9 (nanoseconds) produces sub-microsecond timestamps."""
    pcapng_path = tmp_path / "nano.pcapng"
    frame = build_eth_ipv4_tcp_frame("10.0.0.1", "10.0.0.2", 1001, 443, flags=TH_SYN)

    shb = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    # IDB with option code=9 (if_tsresol), len=1, value=9 (10^-9 s), padded to 4 bytes + end opt
    opt_tsresol = struct.pack("<HHB3x", 9, 1, 9)
    opt_end = struct.pack("<HH", 0, 0)
    idb_len = 8 + 8 + len(opt_tsresol) + len(opt_end) + 4
    idb = (
        struct.pack("<IIHHI", 0x00000001, idb_len, 1, 0, 65535)
        + opt_tsresol
        + opt_end
        + struct.pack("<I", idb_len)
    )

    chunks = [shb, idb]
    for ts_ns in (1_000_000_500, 2_000_000_750):
        ts_high = (ts_ns >> 32) & 0xFFFFFFFF
        ts_low = ts_ns & 0xFFFFFFFF
        pad_len = (-len(frame)) & 3
        padded = frame + (b"\x00" * pad_len)
        blk_len = 28 + len(padded) + 4
        epb = (
            struct.pack("<IIIIIII", 0x00000006, blk_len, 0, ts_high, ts_low, len(frame), len(frame))
            + padded
            + struct.pack("<I", blk_len)
        )
        chunks.append(epb)

    pcapng_path.write_bytes(b"".join(chunks))
    pkts = [pkt async for pkt in PcapReplaySource(pcapng_path, speed="max").packets()]
    assert len(pkts) == 2
    assert abs(pkts[0].ts - 1.0000005) < 1e-9
    assert abs(pkts[1].ts - 2.00000075) < 1e-9
