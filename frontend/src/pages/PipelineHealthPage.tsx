import { EyeOff, Lock, ShieldCheck, Unlink } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { fetchBenchmark, fetchMetrics } from "../api/client";
import { LatencyTrendChart } from "../charts/LatencyTrendChart";
import { EmptyState } from "../components/EmptyState";
import { SkeletonCardGrid, SkeletonPanel } from "../components/Skeleton";
import { useToast } from "../components/Toast";
import { useHealth } from "../hooks/useHealth";
import { useReconnectingWebSocket } from "../hooks/useWebSocket";
import type {
  BenchmarkResponse,
  MetricsResponse,
  WsStatsPayload,
} from "../types/umbra";

export function PipelineHealthPage() {
  const { health, loading: healthLoading, error: healthError } = useHealth();
  const { pushToast } = useToast();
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
      const msg = err instanceof Error ? err.message : "Failed to load pipeline metrics";
      setError(msg);
      pushToast(msg, "error");
    } finally {
      setLoading(false);
    }
  }, [pushToast]);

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

  const maxLatencyBar = cur
    ? Math.max(cur.latency_p99_ms, cur.latency_p95_ms, cur.latency_p50_ms, 1)
    : 1;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#eef2f7]">
            Pipeline Health
          </h1>
          <p className="mt-0.5 text-xs text-[#a8b5c6]">
            Queue occupancy, dropped packets, backpressure events, throughput, latency percentiles, and benchmark results.
          </p>
        </div>
        <span className="rounded border border-[#1f2836] bg-[#10151d] px-2.5 py-1 font-mono text-[11px] text-[#7c8ba1]">
          WS stream: {wsState}
        </span>
      </div>

      {/* Passive-only guarantees (static text card per B6) */}
      <section className="rounded-lg border border-[#283446] bg-[#10151d] p-5">
        <div className="flex items-center gap-2 mb-3">
          <ShieldCheck className="h-4 w-4 text-[#60a5fa]" aria-hidden="true" />
          <h2 className="text-sm font-medium text-[#eef2f7]">Passive-only guarantees</h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div className="rounded-md border border-[#1f2836] bg-[#161d27] p-3 flex items-start gap-2.5">
            <EyeOff className="h-4 w-4 text-[#a8b5c6] shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <div className="font-medium text-[#eef2f7]">Read-only ingest</div>
              <p className="mt-0.5 text-[#a8b5c6]">
                Ingests captures and streams passively with zero outbound sends, DNS queries, or probes.
              </p>
            </div>
          </div>
          <div className="rounded-md border border-[#1f2836] bg-[#161d27] p-3 flex items-start gap-2.5">
            <Lock className="h-4 w-4 text-[#a8b5c6] shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <div className="font-medium text-[#eef2f7]">No decryption</div>
              <p className="mt-0.5 text-[#a8b5c6]">
                TLS and QUIC are inspected solely via unencrypted handshake headers, JA3/JA3S/JA4, sizes, and timing.
              </p>
            </div>
          </div>
          <div className="rounded-md border border-[#1f2836] bg-[#161d27] p-3 flex items-start gap-2.5">
            <Unlink className="h-4 w-4 text-[#a8b5c6] shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <div className="font-medium text-[#eef2f7]">No return path</div>
              <p className="mt-0.5 text-[#a8b5c6]">
                No inline blocking, handshake completion, or assumption that reverse-direction packets exist.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Service Health */}
      <section className="rounded-lg border border-[#1f2836] bg-[#10151d] p-5">
        <h2 className="text-sm font-medium text-[#eef2f7]">Backend Service Health</h2>
        {healthLoading ? (
          <p className="mt-3 text-xs text-[#7c8ba1]">Querying /api/health...</p>
        ) : healthError ? (
          <p className="mt-3 font-mono text-xs text-[#f87171]">
            Unable to reach /api/health: {healthError}
          </p>
        ) : health ? (
          <dl className="mt-3 grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
            <div>
              <dt className="text-[#7c8ba1]">Status</dt>
              <dd className="mt-1 font-mono text-[#4ade80]">{health.status}</dd>
            </div>
            <div>
              <dt className="text-[#7c8ba1]">Service / Version</dt>
              <dd className="mt-1 font-mono text-[#eef2f7]">
                {health.service} v{health.version}
              </dd>
            </div>
            <div>
              <dt className="text-[#7c8ba1]">Passive Only</dt>
              <dd className="mt-1 font-mono text-[#eef2f7]">
                {health.passive_only ? "true" : "false"}
              </dd>
            </div>
            <div className="sm:col-span-3">
              <dt className="text-[#7c8ba1]">Configured Detectors</dt>
              <dd className="mt-1.5 flex flex-wrap gap-1.5">
                {health.detectors_enabled.map((name) => (
                  <span
                    key={name}
                    className="rounded border border-[#283446] bg-[#161d27] px-2 py-0.5 font-mono text-[11px] text-[#a8b5c6]"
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
        <div className="rounded-md border border-[#b91c1c] bg-[#211013] p-3.5 font-mono text-xs text-[#fecaca]">
          {error}
        </div>
      ) : null}

      {/* 6 Pipeline Metric Cards */}
      {loading && !cur ? (
        <div className="space-y-4">
          <SkeletonCardGrid count={4} />
          <SkeletonPanel heightClass="h-56" />
        </div>
      ) : cur ? (
        <>
          <section className="grid grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3">
            <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-4">
              <div className="text-[11px] text-[#7c8ba1]">Queue Depth</div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-[#eef2f7]">
                {cur.queue_depth}
                <span className="text-xs font-normal text-[#7c8ba1]"> / {cur.queue_maxsize}</span>
              </div>
            </div>

            <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-4">
              <div className="text-[11px] text-[#7c8ba1]">Dropped Packets</div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-[#eef2f7]">
                {cur.dropped_packets.toLocaleString()}
              </div>
            </div>

            <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-4">
              <div className="text-[11px] text-[#7c8ba1]">Backpressure Events</div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-[#eef2f7]">
                {cur.backpressure_events.toLocaleString()}
              </div>
            </div>

            <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-4">
              <div className="text-[11px] text-[#7c8ba1]">Throughput (pps)</div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-[#eef2f7]">
                {cur.packets_per_sec.toLocaleString(undefined, { maximumFractionDigits: 1 })}
              </div>
            </div>

            <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-4">
              <div className="text-[11px] text-[#7c8ba1]">Flows / sec</div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-[#eef2f7]">
                {cur.flows_per_sec.toLocaleString(undefined, { maximumFractionDigits: 1 })}
              </div>
            </div>

            <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-4">
              <div className="text-[11px] text-[#7c8ba1]">Memory (RSS)</div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-[#eef2f7]">
                {cur.memory_rss_mb.toFixed(1)} MB
              </div>
            </div>
          </section>

          {/* Latency Percentiles Bars + Trend */}
          <section className="rounded-lg border border-[#1f2836] bg-[#10151d] p-5 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-medium text-[#eef2f7]">
                Alert Detection Latency Percentiles
              </h2>
              <span className="font-mono text-[11px] text-[#7c8ba1]">
                Active flows: {cur.flows_active} • Evicted: {cur.flows_evicted} • Stage delay:{" "}
                {cur.stage_delay_ms_last.toFixed(2)} ms
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {[
                { label: "p50", value: cur.latency_p50_ms, color: "bg-[#3b82f6]" },
                { label: "p95", value: cur.latency_p95_ms, color: "bg-[#d97706]" },
                { label: "p99", value: cur.latency_p99_ms, color: "bg-[#dc2626]" },
              ].map((bar) => (
                <div
                  key={bar.label}
                  className="rounded-md border border-[#1f2836] bg-[#161d27] p-3 space-y-2"
                >
                  <div className="flex items-center justify-between font-mono text-xs">
                    <span className="uppercase text-[#a8b5c6]">{bar.label}</span>
                    <span className="tabular-nums text-[#eef2f7] font-semibold">
                      {bar.value.toFixed(2)} ms
                    </span>
                  </div>
                  <div className="h-2 w-full rounded-sm bg-[#0a0e13] overflow-hidden">
                    <div
                      className={`h-full ${bar.color}`}
                      style={{
                        width: `${Math.max(
                          bar.value > 0 ? 4 : 0,
                          Math.round((bar.value / maxLatencyBar) * 100)
                        )}%`,
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>

            <LatencyTrendChart snapshots={metrics?.snapshots ?? []} />
          </section>
        </>
      ) : null}

      {/* Benchmark Results Panel */}
      <section className="rounded-lg border border-[#1f2836] bg-[#10151d] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-medium text-[#eef2f7]">Benchmark results</h2>
          {benchmark?.available && benchmark.source ? (
            <span className="font-mono text-[11px] text-[#7c8ba1]">
              Source: {benchmark.source}
            </span>
          ) : null}
        </div>
        {benchmark?.available && benchmark.data ? (
          Array.isArray((benchmark.data as { results?: unknown }).results) ? (
            (() => {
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
                <div className="space-y-4">
                  <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-[#a8b5c6]">
                    <span>CPU: {bData.environment?.cpu_model ?? "—"}</span>
                    <span>RAM: {bData.environment?.total_ram_gb ?? "—"} GB</span>
                    <span>OS: {bData.environment?.os ?? "—"}</span>
                    <span>Python: {bData.environment?.python_version ?? "—"}</span>
                    <span>
                      Peak RSS: {bData.max_peak_rss_mb ?? "—"} MB (
                      {bData.within_memory_budget ? "within <2 GB" : "exceeds 2 GB"})
                    </span>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-[#283446] text-[#7c8ba1]">
                        <tr>
                          <th className="py-2 pr-3 font-medium">Dataset</th>
                          <th className="py-2 pr-3 font-medium text-right">Packets</th>
                          <th className="py-2 pr-3 font-medium text-right">Packets/s</th>
                          <th className="py-2 pr-3 font-medium text-right">Flows/s</th>
                          <th className="py-2 pr-3 font-medium text-right">Mbps</th>
                          <th className="py-2 pr-3 font-medium">p50 / p95 / p99 (ms)</th>
                          <th className="py-2 pr-3 font-medium text-right">Peak RSS</th>
                          <th className="py-2 font-medium text-right">Drops / BP</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1f2836] font-mono">
                        {bData.results.map((r) => (
                          <tr key={r.dataset}>
                            <td className="py-2 pr-3 text-[#eef2f7]">{r.dataset}</td>
                            <td className="py-2 pr-3 text-right tabular-nums text-[#a8b5c6]">
                              {r.packets_per_run.toLocaleString()}
                            </td>
                            <td className="py-2 pr-3 text-right tabular-nums text-[#eef2f7]">
                              {r.packets_per_sec.median.toLocaleString()}
                            </td>
                            <td className="py-2 pr-3 text-right tabular-nums text-[#a8b5c6]">
                              {r.flows_per_sec.median.toLocaleString()}
                            </td>
                            <td className="py-2 pr-3 text-right tabular-nums text-[#a8b5c6]">
                              {r.mbps.median.toFixed(2)}
                            </td>
                            <td className="py-2 pr-3 tabular-nums text-[#a8b5c6]">
                              {r.latency_p50_ms.median.toFixed(2)} /{" "}
                              {r.latency_p95_ms.median.toFixed(2)} /{" "}
                              {r.latency_p99_ms.median.toFixed(2)}
                            </td>
                            <td className="py-2 pr-3 text-right tabular-nums text-[#a8b5c6]">
                              {r.peak_rss_mb.max.toFixed(1)} MB
                            </td>
                            <td className="py-2 text-right tabular-nums text-[#7c8ba1]">
                              {r.dropped_packets} / {r.backpressure_events}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              );
            })()
          ) : (
            <pre className="overflow-x-auto rounded border border-[#1f2836] bg-[#0a0e13] p-4 font-mono text-xs text-[#eef2f7]">
              {JSON.stringify(benchmark.data, null, 2)}
            </pre>
          )
        ) : (
          <EmptyState
            title="No benchmark results found"
            description="Run python scripts/dev.py bench to generate docs/benchmark.json from real streaming runs."
            actionLabel="Start a replay"
            actionTo="/analysis"
          />
        )}
      </section>
    </div>
  );
}
