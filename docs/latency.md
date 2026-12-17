# UMBRA Bounded Latency Definition & Measurement

## 1. Alert Detection Latency Definition (Rule R3)

Per Engineering Rule **R3**, UMBRA defines alert latency as:

$$
\text{detection\_latency\_ms} = \left(t_{\text{emit}} - t_{\text{evidence\_complete}}\right) \times 1000
$$

where $t_{\text{evidence\_complete}}$ is the timestamp of the packet that completed the window evidence:
- **At `max` replay speed (and live capture):** $t_{\text{evidence\_complete}}$ is the monotonic `ingest_ts` captured when the packet entered the pipeline from `PacketSource`, and $t_{\text{emit}}$ is the monotonic wall-clock time when the detector produces the alert.
- **At `1x` (or `10x`) paced replay:** $t_{\text{evidence\_complete}}$ corresponds to the replay-clock-adjusted capture timestamp (`replay_start_mono + paused_total + (pkt.ts - first_pkt_ts) / speed`), which closely tracks the packet's `ingest_ts` once the monotonic pacer releases the packet.

Windowing itself (tumbling 5s and sliding 60s boundaries) is strictly driven by **event time (`pkt.ts`)**, never wall-clock time, ensuring identical feature and detection outputs regardless of replay speed (`1x`, `10x`, `max`).

## 2. Pipeline Stage Instrumentation

`StreamingPipeline` (`backend/app/ingest/pipeline.py`) exposes bounded queue and stage metrics via `PipelineMetrics`:
- `queue_depth`: current occupancy of the bounded `asyncio.Queue` between `PacketSource` and `FlowTable` / `WindowManager`.
- `queue_maxsize`: configured upper bound (`QUEUE_MAXSIZE`, default `10000`).
- `backpressure_events`: number of times the producer encountered a full queue in replay mode (`drop_on_full=False`) and blocked instead of dropping packets.
- `dropped_packets`: number of packets dropped in live mode (`drop_on_full=True`) when the queue was full.
- `stage_delay_ms_last`: most recent per-packet queue + flow-table processing delay in milliseconds.

## 3. Percentile Reporting & Benchmark Integration

Aggregated latency percentiles (`p50`, `p95`, `p99`) across emitted alerts and `/api/metrics` endpoint wiring are implemented in Milestone 5 and benchmarked across sustained packet rates in Milestone 8 (`docs/benchmark.md`).
