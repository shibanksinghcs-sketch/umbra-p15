import { EmptyState } from "../components/EmptyState";
import { useHealth } from "../hooks/useHealth";

export function PipelineHealthPage() {
  const { health, loading, error } = useHealth();

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">Pipeline Health</h2>
        <p className="mt-1 text-sm text-slate-400">
          API liveness, queue depths, packet drops, backpressure events, latency percentiles, and benchmark results.
        </p>
      </div>

      <section className="rounded-lg border border-[#26303d] bg-[#11161d] p-5">
        <h3 className="text-sm font-medium text-slate-200">Backend Service Health</h3>
        {loading ? (
          <p className="mt-3 text-sm text-slate-400">Querying /api/health...</p>
        ) : error ? (
          <p className="mt-3 font-mono text-sm text-rose-400">
            Unable to reach /api/health: {error}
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

      <EmptyState
        title="Streaming pipeline metrics and benchmarks not yet recorded"
        description="Measured packets/sec, flows/sec, p50/p95/p99 alert latency, queue depths, and peak memory usage will appear here once streaming metrics and benchmark runs are active."
        detail="Milestone 1 shell — /api/metrics and bench output will be wired in Milestones 5–8."
      />
    </div>
  );
}
