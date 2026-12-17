import { useCallback, useEffect, useState } from "react";
import { fetchBenchmark, fetchMetrics } from "../api/client";
import { LatencyTrendChart } from "../charts/LatencyTrendChart";
import { EmptyState } from "../components/EmptyState";
import { useHealth } from "../hooks/useHealth";
import { useReconnectingWebSocket } from "../hooks/useWebSocket";
import type {
  BenchmarkResponse,
  MetricsResponse,
  WsStatsPayload,
} from "../types/umbra";

export function PipelineHealthPage() {
  const { health, loading: healthLoading, error: healthError } = useHealth();
  const [metrics, setMetrics] = useState<MetricsResponse | null>(null);
  const [benchmark, setBenchmark] = useState<BenchmarkResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const loadMetricsAndBenchmark = useCallback(async () => {
    try {
      const [m, b] = await Promise.all([fetchMetrics(), fetchBenchmark()]);
      setMetrics(m);
      setBenchmark(b);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load pipeline metrics");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadMetricsAndBenchmark();
    const timer = window.setInterval(() => {
      void fetchMetrics()
        .then(setMetrics)
        .catch(() => {});
    }, 2000);
    return () => window.clearInterval(timer);
  }, [loadMetricsAndBenchmark]);

  const handleWsStats = useCallback((payload: WsStatsPayload) => {
    setMetrics((prev) => ({
      current: payload.metrics,
      snapshots: prev
        ? [...prev.snapshots.slice(-99), payload.metrics]
        : [payload.metrics],
    }));
  }, []);

  const wsState = useReconnectingWebSocket<WsStatsPayload>("/ws/stats", handleWsStats);
  const cur = metrics?.current ?? null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">Pipeline Health</h2>
          <p className="mt-1 text-sm text-slate-400">
            Queue occupancy, packet drops, backpressure events, alert latency percentiles, and process RSS memory.
          </p>
        </div>
        <span className="rounded border border-[#26303d] bg-[#11161d] px-2.5 py-1 font-mono text-xs text-slate-400">
          WS Stream: {wsState}
        </span>
      </div>

      {/* Service Health */}
      <section className="rounded-lg border border-[#26303d] bg-[#11161d] p-5">
        <h3 className="text-sm font-medium text-slate-200">Backend Service Health</h3>
        {healthLoading ? (
          <p className="mt-3 text-sm text-slate-400">Querying /api/health...</p>
        ) : healthError ? (
          <p className="mt-3 font-mono text-sm text-rose-400">
            Unable to reach /api/health: {healthError}
          </p>
        ) : health ? (
          <dl className="mt-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 text-sm">
            <div>
              <dt className="text-xs text-slate-400">Status</dt>
              <dd className="mt-1 font-mono text-emerald-400">{health.status}</dd>
            </div>
            <div>
              <dt className="text-xs text-slate-400">Service / Version</dt>
              <dd className="mt-1 font-mono text-slate-200">
                {health.service} {health.version}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-slate-400">Passive Only</dt>
              <dd className="mt-1 font-mono text-slate-200">
                {health.passive_only ? "true" : "false"}
              </dd>
            </div>
            <div className="sm:col-span-2 lg:col-span-3">
              <dt className="text-xs text-slate-400">Configured Detectors</dt>
              <dd className="mt-1.5 flex flex-wrap gap-2">
                {health.detectors_enabled.map((name) => (
                  <span
                    key={name}
                    className="rounded border border-[#2b3746] bg-[#171e27] px-2.5 py-0.5 font-mono text-xs text-slate-300"
                  >
                    {name}
                  </span>
                ))}
              </dd>
            </div>
          </dl>
        ) : null}
      </section>

      {error ? (
        <div className="rounded border border-rose-800/70 bg-[#141118] p-4 font-mono text-xs text-rose-300">
          {error}
        </div>
      ) : null}

      {/* Live Pipeline Metrics */}
      {loading && !cur ? (
        <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-8 text-sm text-slate-400">
          Loading pipeline metrics...
        </div>
      ) : cur ? (
        <>
          <section className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-4">
              <div className="text-xs text-slate-400">Queue Depth</div>
              <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-slate-100">
                {cur.queue_depth} / {cur.queue_maxsize}
              </div>
              <div className="mt-1 font-mono text-xs text-slate-500">
                Backpressure: {cur.backpressure_events}
              </div>
            </div>

            <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-4">
              <div className="text-xs text-slate-400">Dropped Packets</div>
              <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-slate-100">
                {cur.dropped_packets}
              </div>
              <div className="mt-1 font-mono text-xs text-slate-500">
                Stage delay: {cur.stage_delay_ms_last.toFixed(2)} ms
              </div>
            </div>

            <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-4">
              <div className="text-xs text-slate-400">Measured Rate</div>
              <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-slate-100">
                {cur.packets_per_sec.toFixed(1)} pps
              </div>
              <div className="mt-1 font-mono text-xs text-slate-500">
                {cur.flows_per_sec.toFixed(1)} flows/s
              </div>
            </div>

            <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-4">
              <div className="text-xs text-slate-400">Process RSS Memory</div>
              <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-slate-100">
                {cur.memory_rss_mb.toFixed(1)} MB
              </div>
              <div className="mt-1 font-mono text-xs text-slate-500">
                Active flows: {cur.flows_active} (evicted {cur.flows_evicted})
              </div>
            </div>
          </section>

          <section className="rounded-lg border border-[#26303d] bg-[#11161d] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h3 className="text-sm font-medium text-slate-200">
                Alert Detection Latency Percentiles
              </h3>
              <div className="flex flex-wrap gap-4 font-mono text-xs tabular-nums">
                <span className="text-sky-300">p50: {cur.latency_p50_ms.toFixed(2)} ms</span>
                <span className="text-amber-300">p95: {cur.latency_p95_ms.toFixed(2)} ms</span>
                <span className="text-rose-300">p99: {cur.latency_p99_ms.toFixed(2)} ms</span>
              </div>
            </div>
            <LatencyTrendChart snapshots={metrics?.snapshots ?? []} />
          </section>
        </>
      ) : null}

      {/* Benchmark Results Panel */}
      <section className="rounded-lg border border-[#26303d] bg-[#11161d] p-5 space-y-3">
        <h3 className="text-sm font-medium text-slate-200">Benchmark Results</h3>
        {benchmark?.available && benchmark.data ? (
          <pre className="overflow-x-auto rounded border border-[#1e2733] bg-[#0b0f14] p-4 font-mono text-xs text-slate-200">
            {JSON.stringify(benchmark.data, null, 2)}
          </pre>
        ) : (
          <EmptyState
            title="Run the benchmark (Milestone 8)"
            description="No generated benchmark artifact (docs/benchmark.json) was found on disk. Benchmark metrics are populated only from real bench/ runs."
          />
        )}
      </section>
    </div>
  );
}
