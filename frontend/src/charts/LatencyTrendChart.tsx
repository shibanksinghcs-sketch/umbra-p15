import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { MetricsSnapshot } from "../types/umbra";

export function LatencyTrendChart({ snapshots }: { snapshots: MetricsSnapshot[] }) {
  if (snapshots.length === 0) {
    return (
      <div className="flex h-56 items-center justify-center rounded border border-dashed border-[#26303d] text-xs text-slate-500">
        No metrics snapshots recorded yet. Start or replay a capture session to observe latency percentiles.
      </div>
    );
  }

  const data = snapshots.map((s, idx) => ({
    label: `#${idx + 1}`,
    p50: s.latency_p50_ms,
    p95: s.latency_p95_ms,
    p99: s.latency_p99_ms,
    pps: s.packets_per_sec,
  }));

  return (
    <div className="h-56 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 8, right: 16, left: 0, bottom: 4 }}>
          <CartesianGrid stroke="#1e2733" strokeDasharray="3 3" />
          <XAxis dataKey="label" stroke="#64748b" fontSize={11} />
          <YAxis stroke="#64748b" fontSize={11} unit=" ms" />
          <Tooltip
            contentStyle={{
              backgroundColor: "#0f141b",
              borderColor: "#2b3746",
              color: "#e2e8f0",
              fontSize: "12px",
            }}
          />
          <Legend wrapperStyle={{ fontSize: "12px" }} />
          <Line
            type="monotone"
            dataKey="p50"
            name="p50 (ms)"
            stroke="#38bdf8"
            strokeWidth={1.75}
            dot={false}
            isAnimationActive={false}
          />
          <Line
            type="monotone"
            dataKey="p95"
            name="p95 (ms)"
            stroke="#d97706"
            strokeWidth={1.75}
            dot={false}
            isAnimationActive={false}
          />
          <Line
            type="monotone"
            dataKey="p99"
            name="p99 (ms)"
            stroke="#e11d48"
            strokeWidth={1.75}
            dot={false}
            isAnimationActive={false}
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}
