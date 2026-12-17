"""Reproducible streaming benchmark harness generating docs/benchmark.md & docs/benchmark.json."""

from __future__ import annotations

import argparse
import asyncio
import gc
import json
import platform
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import psutil

from app.alerts.aggregator import AlertAggregator
from app.core.config import Settings
from app.detectors.base import DetectorContext
from app.detectors.registry import build_default_registry
from app.flows.table import FlowRecord, FlowTable
from app.ingest.pcap_source import PcapReplaySource
from app.ingest.pipeline import StreamingPipeline
from app.schemas.packet import ParsedPacket
from app.windows.manager import WindowManager
from bench.generate_load import DEFAULT_PROFILES, generate_benchmark_loads


def _detect_cpu_model() -> str:
    """Best-effort CPU model string without external dependencies."""
    if platform.system() == "Windows":
        try:
            out = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor).Name"],
                text=True,
                timeout=5,
            ).strip()
            if out:
                return out.splitlines()[0].strip()
        except Exception:
            pass
    proc = platform.processor().strip()
    return proc or platform.machine() or "Unknown CPU"


async def _run_single_trial(pcap_path: Path, settings: Settings) -> dict[str, Any]:
    """Replay one PCAP at max speed through StreamingPipeline + WindowManager + Detectors."""
    gc.collect()
    proc = psutil.Process()
    baseline_rss = proc.memory_info().rss
    peak_rss = baseline_rss

    flow_table = FlowTable(
        idle_timeout=settings.flow_idle_timeout,
        active_timeout=settings.flow_active_timeout,
        max_flows=settings.max_flows,
    )
    window_manager = WindowManager(tumbling_sec=5.0, sliding_sec=60.0)
    ctx = DetectorContext(session_id="benchmark", data_origin="SYNTHETIC", replay_speed="max")
    registry = build_default_registry(settings, ctx=ctx)
    aggregator = AlertAggregator()

    bytes_total = 0
    latencies_ms: list[float] = []

    def _on_flow(pkt: ParsedPacket, flow: FlowRecord) -> None:
        nonlocal bytes_total, peak_rss
        bytes_total += pkt.length
        if pipeline.metrics.packets_processed % 1000 == 0:
            rss = proc.memory_info().rss
            if rss > peak_rss:
                peak_rss = rss
        for win in window_manager.update(pkt, flow):
            raw_alerts = registry.evaluate(win)
            for alert in aggregator.process(raw_alerts):
                latencies_ms.append(alert.detection_latency_ms)

    source = PcapReplaySource(pcap_path, speed="max")
    pipeline = StreamingPipeline(
        source,
        flow_table=flow_table,
        queue_maxsize=settings.queue_maxsize,
        drop_on_full=False,
        on_flow=_on_flow,
    )

    t0 = time.perf_counter()
    metrics = await pipeline.run()
    for win in window_manager.flush():
        raw_alerts = registry.evaluate(win)
        for alert in aggregator.process(raw_alerts):
            latencies_ms.append(alert.detection_latency_ms)
    duration_sec = max(1e-6, time.perf_counter() - t0)

    end_rss = proc.memory_info().rss
    peak_rss = max(peak_rss, end_rss)
    peak_rss_mb = peak_rss / (1024 * 1024)
    rss_growth_mb = max(0.0, (peak_rss - baseline_rss) / (1024 * 1024))

    if latencies_ms:
        arr = np.asarray(latencies_ms, dtype=np.float64)
        p50 = float(np.percentile(arr, 50))
        p95 = float(np.percentile(arr, 95))
        p99 = float(np.percentile(arr, 99))
    else:
        p50 = p95 = p99 = 0.0

    packets = metrics.packets_processed
    flows = flow_table.total_flows_created
    pps = packets / duration_sec
    fps = flows / duration_sec
    mbps = (bytes_total * 8.0) / (duration_sec * 1_000_000.0)

    return {
        "duration_sec": round(duration_sec, 4),
        "packets_processed": packets,
        "flows_created": flows,
        "alerts_emitted": len(aggregator.active_alerts()),
        "bytes_total": bytes_total,
        "packets_per_sec": round(pps, 2),
        "flows_per_sec": round(fps, 2),
        "mbps": round(mbps, 3),
        "latency_p50_ms": round(p50, 3),
        "latency_p95_ms": round(p95, 3),
        "latency_p99_ms": round(p99, 3),
        "peak_rss_mb": round(peak_rss_mb, 2),
        "rss_growth_mb": round(rss_growth_mb, 2),
        "dropped_packets": metrics.dropped_packets,
        "backpressure_events": metrics.backpressure_events,
    }


def _summarize_trials(
    dataset_name: str,
    pcap_path: Path,
    trials: list[dict[str, Any]],
) -> dict[str, Any]:
    def _med_rng(key: str) -> dict[str, float]:
        vals = [float(t[key]) for t in trials]
        return {
            "median": round(statistics.median(vals), 3),
            "min": round(min(vals), 3),
            "max": round(max(vals), 3),
        }

    return {
        "dataset": dataset_name,
        "pcap_file": pcap_path.name,
        "file_size_mb": round(pcap_path.stat().st_size / (1024 * 1024), 3),
        "packets_per_run": int(trials[0]["packets_processed"]),
        "flows_per_run": int(trials[0]["flows_created"]),
        "alerts_per_run": int(trials[0]["alerts_emitted"]),
        "repeats": len(trials),
        "duration_sec": _med_rng("duration_sec"),
        "packets_per_sec": _med_rng("packets_per_sec"),
        "flows_per_sec": _med_rng("flows_per_sec"),
        "mbps": _med_rng("mbps"),
        "latency_p50_ms": _med_rng("latency_p50_ms"),
        "latency_p95_ms": _med_rng("latency_p95_ms"),
        "latency_p99_ms": _med_rng("latency_p99_ms"),
        "peak_rss_mb": _med_rng("peak_rss_mb"),
        "rss_growth_mb": _med_rng("rss_growth_mb"),
        "dropped_packets": int(max(int(t["dropped_packets"]) for t in trials)),
        "backpressure_events": int(max(int(t["backpressure_events"]) for t in trials)),
        "trials": trials,
    }


def _render_markdown(report: dict[str, Any]) -> str:
    env = report["environment"]
    lines = [
        "# UMBRA Streaming Benchmark Report",
        "",
        f"Generated automatically by `bench/run_benchmark.py` on `{report['generated_at']}`.",
        "",
        "## Host Environment",
        "",
        f"- **CPU Model:** {env['cpu_model']}",
        f"- **Physical / Logical Cores:** {env['cpu_cores_physical']} / {env['cpu_cores_logical']}",
        f"- **System RAM:** {env['total_ram_gb']} GB",
        f"- **OS:** {env['os']}",
        f"- **Python Version:** {env['python_version']}",
        f"- **Detectors Enabled:** {', '.join(report['detectors_enabled'])}",
        f"- **Memory Budget (Rule R7):** Peak RSS `{report['max_peak_rss_mb']} MB` "
        f"(within `< 2048 MB` target: `{report['within_memory_budget']}`)",
        "",
        "## Measured Throughput & Latency (Median [Min–Max] Across Repeats)",
        "",
        "| Dataset | Size (MB) | Packets | Duration (s) | Packets/sec | Flows/sec | Mbps | "
        "p50 / p95 / p99 Latency (ms) | Peak RSS (MB) | Drops / Backpressure |",
        "|---|---:|---:|---:|---:|---:|---:|---|---:|---:|",
    ]

    for row in report["results"]:
        dur = row["duration_sec"]
        pps = row["packets_per_sec"]
        fps = row["flows_per_sec"]
        mbps = row["mbps"]
        p50 = row["latency_p50_ms"]["median"]
        p95 = row["latency_p95_ms"]["median"]
        p99 = row["latency_p99_ms"]["median"]
        rss = row["peak_rss_mb"]
        lines.append(
            f"| `{row['dataset']}` | {row['file_size_mb']:.2f} | {row['packets_per_run']:,} | "
            f"{dur['median']:.2f} [{dur['min']:.2f}–{dur['max']:.2f}] | "
            f"{pps['median']:,.1f} [{pps['min']:,.1f}–{pps['max']:,.1f}] | "
            f"{fps['median']:,.1f} [{fps['min']:,.1f}–{fps['max']:,.1f}] | "
            f"{mbps['median']:.2f} [{mbps['min']:.2f}–{mbps['max']:.2f}] | "
            f"{p50:.2f} / {p95:.2f} / {p99:.2f} | "
            f"{rss['median']:.1f} [{rss['min']:.1f}–{rss['max']:.1f}] | "
            f"{row['dropped_packets']} / {row['backpressure_events']} |"
        )

    lines.extend(
        [
            "",
            "## Methodology & Notes",
            "",
            "- Every benchmark run replays a labelled `SYNTHETIC` mixed-traffic PCAP generated by "
            "`bench/generate_load.py` through `PcapReplaySource(speed='max') -> "
            "PacketParser(dpkt) -> StreamingPipeline -> FlowTable -> WindowManager -> "
            "DetectorRegistry -> AlertAggregator`.",
            "- Alert latency follows `docs/latency.md` "
            "(`wall_clock_emit_time - packet_ingest_ts` in ms at `max` speed).",
            "- Numbers above are directly measured on this host; "
            "no hardcoded or extrapolated figures.",
            "",
        ]
    )
    return "\n".join(lines)


def run_benchmark_suite(
    *,
    load_dir: Path,
    sizes: list[str],
    repeats: int,
    out_json: Path,
    out_md: Path,
) -> dict[str, Any]:
    """Generate benchmark captures if needed, run repeated trials, and write JSON + Markdown."""
    settings = Settings()
    generated = generate_benchmark_loads(load_dir, sizes)

    results: list[dict[str, Any]] = []
    for (pcap_path, _manifest_path), size_name in zip(generated, sizes, strict=True):
        trials = []
        for _ in range(repeats):
            trial = asyncio.run(_run_single_trial(pcap_path, settings))
            trials.append(trial)
        results.append(_summarize_trials(f"{size_name} ({pcap_path.stem})", pcap_path, trials))

    max_peak_rss_mb = max(float(r["peak_rss_mb"]["max"]) for r in results) if results else 0.0
    total_ram_gb = round(psutil.virtual_memory().total / (1024**3), 2)

    report: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "cpu_model": _detect_cpu_model(),
            "cpu_cores_physical": psutil.cpu_count(logical=False) or 1,
            "cpu_cores_logical": psutil.cpu_count(logical=True) or 1,
            "total_ram_gb": total_ram_gb,
            "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "python_version": sys.version.split()[0],
        },
        "detectors_enabled": list(settings.detectors_enabled),
        "queue_maxsize": settings.queue_maxsize,
        "max_flows": settings.max_flows,
        "max_peak_rss_mb": round(max_peak_rss_mb, 2),
        "within_memory_budget": max_peak_rss_mb < 2048.0,
        "results": results,
    }

    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    out_md.write_text(_render_markdown(report), encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run UMBRA streaming throughput & latency benchmark"
    )
    parser.add_argument("--load-dir", type=Path, default=Path("data/samples/bench"))
    parser.add_argument(
        "--sizes",
        nargs="+",
        choices=list(DEFAULT_PROFILES.keys()),
        default=["small", "medium", "large"],
    )
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--out-json", type=Path, default=Path("docs/benchmark.json"))
    parser.add_argument("--out-md", type=Path, default=Path("docs/benchmark.md"))
    args = parser.parse_args(argv)

    if args.repeats < 1:
        parser.error("--repeats must be >= 1")

    report = run_benchmark_suite(
        load_dir=args.load_dir,
        sizes=args.sizes,
        repeats=args.repeats,
        out_json=args.out_json,
        out_md=args.out_md,
    )
    print(f"Wrote {args.out_json} and {args.out_md}")
    for row in report["results"]:
        print(
            f"  {row['dataset']}: "
            f"{row['packets_per_sec']['median']:,.1f} pps | "
            f"{row['flows_per_sec']['median']:,.1f} flows/s | "
            f"{row['mbps']['median']:.2f} Mbps | "
            f"p95={row['latency_p95_ms']['median']:.2f} ms | "
            f"peak_rss={row['peak_rss_mb']['max']:.1f} MB"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
