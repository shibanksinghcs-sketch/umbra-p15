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
      <section className="rounded-lg border border-[#26303d] bg-[#11161d] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-medium text-slate-200">Benchmark Results</h3>
          {benchmark?.available && benchmark.source ? (
            <span className="font-mono text-[11px] text-slate-400">
              Source: {benchmark.source}
            </span>
          ) : null}
        </div>
        {benchmark?.available && benchmark.data ? (
          Array.isArray((benchmark.data as { results?: unknown }).results) ? (
            <div className="space-y-4">
              {(() => {
                const bData = benchmark.data as {
                  generated_at?: string;
                  max_peak_rss_mb?: number;
                  within_memory_budget?: boolean;
                  environment?: {
                    cpu_model?: string;
                    total_ram_gb?: number;
                    os?: string;
                    python_version?: string;
                  };
                  results: Array<{
                    dataset: string;
                    file_size_mb: number;
                    packets_per_run: number;
                    packets_per_sec: { median: number; min: number; max: number };
                    flows_per_sec: { median: number; min: number; max: number };
                    mbps: { median: number; min: number; max: number };
                    latency_p50_ms: { median: number };
                    latency_p95_ms: { median: number };
                    latency_p99_ms: { median: number };
                    peak_rss_mb: { median: number; max: number };
                    dropped_packets: number;
                    backpressure_events: number;
                  }>;
                };
                return (
                  <>
                    <div className="flex flex-wrap gap-4 font-mono text-xs text-slate-400">
                      <span>CPU: {bData.environment?.cpu_model ?? "—"}</span>
                      <span>RAM: {bData.environment?.total_ram_gb ?? "—"} GB</span>
                      <span>OS: {bData.environment?.os ?? "—"}</span>
                      <span>
                        Peak RSS: {bData.max_peak_rss_mb ?? "—"} MB (
                        {bData.within_memory_budget ? "within <2 GB" : "exceeds 2 GB"})
                      </span>
                    </div>
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-[#26303d] text-slate-400">
                          <tr>
                            <th className="py-2 pr-3 font-medium">Dataset</th>
                            <th className="py-2 pr-3 font-medium">Packets</th>
                            <th className="py-2 pr-3 font-medium">Packets/s (med)</th>
                            <th className="py-2 pr-3 font-medium">Flows/s (med)</th>
                            <th className="py-2 pr-3 font-medium">Mbps (med)</th>
                            <th className="py-2 pr-3 font-medium">p50 / p95 / p99 (ms)</th>
                            <th className="py-2 pr-3 font-medium">Peak RSS</th>
                            <th className="py-2 font-medium">Drops / BP</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#1e2733] font-mono">
                          {bData.results.map((r) => (
                            <tr key={r.dataset}>
                              <td className="py-2 pr-3 text-slate-200">{r.dataset}</td>
                              <td className="py-2 pr-3 tabular-nums text-slate-300">
                                {r.packets_per_run.toLocaleString()}
                              </td>
                              <td className="py-2 pr-3 tabular-nums text-slate-100">
                                {r.packets_per_sec.median.toLocaleString()}
                              </td>
                              <td className="py-2 pr-3 tabular-nums text-slate-200">
                                {r.flows_per_sec.median.toLocaleString()}
                              </td>
                              <td className="py-2 pr-3 tabular-nums text-slate-200">
                                {r.mbps.median.toFixed(2)}
                              </td>
                              <td className="py-2 pr-3 tabular-nums text-slate-300">
                                {r.latency_p50_ms.median.toFixed(2)} /{" "}
                                {r.latency_p95_ms.median.toFixed(2)} /{" "}
                                {r.latency_p99_ms.median.toFixed(2)}
                              </td>
                              <td className="py-2 pr-3 tabular-nums text-slate-300">
                                {r.peak_rss_mb.max.toFixed(1)} MB
                              </td>
                              <td className="py-2 tabular-nums text-slate-400">
                                {r.dropped_packets} / {r.backpressure_events}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </>
                );
              })()}
            </div>
          ) : (
            <pre className="overflow-x-auto rounded border border-[#1e2733] bg-[#0b0f14] p-4 font-mono text-xs text-slate-200">
              {JSON.stringify(benchmark.data, null, 2)}
            </pre>
          )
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
