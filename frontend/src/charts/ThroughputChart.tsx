import {
  Area,
  AreaChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { TOKENS, TOOLTIP_STYLE } from "../theme/tokens";
import type { TrafficPoint } from "../types/umbra";

interface ThroughputChartProps {
  points: TrafficPoint[];
}

export function ThroughputChart({ points }: ThroughputChartProps) {
  if (points.length === 0) {
    return (
      <div className="flex h-64 items-center justify-center rounded border border-dashed border-[#283446] text-xs text-[#7c8ba1]">
        No throughput samples recorded yet for this session.
      </div>
    );
  }

  const baseTs = points[0].ts;
  const chartData = points.map((p) => ({
    relSec: `+${(p.ts - baseTs).toFixed(0)}s`,
    pps: Number(p.pps.toFixed(1)),
    kbps: Number((p.bps / 1000).toFixed(2)),
  }));

  return (
    <div className="h-64 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={chartData} margin={{ top: 8, right: 16, left: 0, bottom: 4 }}>
          <CartesianGrid stroke={TOKENS.chart.grid} strokeDasharray="3 3" vertical={false} />
          <XAxis
            dataKey="relSec"
            stroke={TOKENS.chart.axis}
            fontSize={11}
            tickLine={false}
            axisLine={{ stroke: TOKENS.border.default }}
          />
          <YAxis
            yAxisId="left"
            stroke={TOKENS.chart.axis}
            fontSize={11}
            tickLine={false}
            axisLine={false}
          />
          <YAxis
            yAxisId="right"
            orientation="right"
            stroke={TOKENS.chart.axis}
            fontSize={11}
            tickLine={false}
            axisLine={false}
          />
          <Tooltip contentStyle={TOOLTIP_STYLE} />
          <Legend wrapperStyle={{ fontSize: "11px", color: TOKENS.text.secondary }} />
          <Area
            yAxisId="left"
            type="monotone"
            dataKey="pps"
            name="Packets / s"
            stroke={TOKENS.accent.base}
            fill={TOKENS.accent.base}
            fillOpacity={0.14}
            strokeWidth={1.75}
            dot={false}
            isAnimationActive={false}
          />
          <Area
            yAxisId="right"
            type="monotone"
            dataKey="kbps"
            name="kbps"
            stroke={TOKENS.chart.secondarySeries}
            fill={TOKENS.chart.secondarySeries}
            fillOpacity={0.1}
            strokeWidth={1.5}
            dot={false}
            isAnimationActive={false}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
