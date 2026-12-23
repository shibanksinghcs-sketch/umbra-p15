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
import { SEVERITY_COLORS, TOKENS, TOOLTIP_STYLE } from "../theme/tokens";
import type { MetricsSnapshot } from "../types/umbra";

export function LatencyTrendChart({ snapshots }: { snapshots: MetricsSnapshot[] }) {
  if (snapshots.length === 0) {
    return (
      <div className="flex h-56 items-center justify-center rounded border border-dashed border-[#283446] text-xs text-[#7c8ba1]">
        No metrics snapshots recorded yet. Start a replay to observe latency percentiles.
      </div>
    );
  }

  const data = snapshots.map((s, idx) => ({
    label: `#${idx + 1}`,
    p50: s.latency_p50_ms,
    p95: s.latency_p95_ms,
    p99: s.latency_p99_ms,
  }));

  return (
    <div className="h-56 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 8, right: 16, left: 0, bottom: 4 }}>
          <CartesianGrid stroke={TOKENS.chart.grid} strokeDasharray="3 3" vertical={false} />
          <XAxis
            dataKey="label"
            stroke={TOKENS.chart.axis}
            fontSize={11}
            tickLine={false}
            axisLine={{ stroke: TOKENS.border.default }}
          />
          <YAxis
            stroke={TOKENS.chart.axis}
            fontSize={11}
            unit=" ms"
            tickLine={false}
            axisLine={false}
          />
          <Tooltip contentStyle={TOOLTIP_STYLE} />
          <Legend wrapperStyle={{ fontSize: "11px", color: TOKENS.text.secondary }} />
          <Line
            type="monotone"
            dataKey="p50"
            name="p50 (ms)"
            stroke={TOKENS.accent.base}
            strokeWidth={1.75}
            dot={false}
            isAnimationActive={false}
          />
          <Line
            type="monotone"
            dataKey="p95"
            name="p95 (ms)"
            stroke={SEVERITY_COLORS.medium.hex}
            strokeWidth={1.75}
            dot={false}
            isAnimationActive={false}
          />
          <Line
            type="monotone"
            dataKey="p99"
            name="p99 (ms)"
            stroke={SEVERITY_COLORS.critical.hex}
            strokeWidth={1.75}
            dot={false}
            isAnimationActive={false}
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}
