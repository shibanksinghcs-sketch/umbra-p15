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
import type { TrafficPoint } from "../types/umbra";

interface ThroughputChartProps {
  points: TrafficPoint[];
}

export function ThroughputChart({ points }: ThroughputChartProps) {
  if (points.length === 0) {
    return (
      <div className="flex h-60 items-center justify-center rounded border border-dashed border-[#26303d] text-xs text-slate-500">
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
    <div className="h-60 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={chartData} margin={{ top: 8, right: 16, left: 0, bottom: 4 }}>
          <CartesianGrid stroke="#1e2733" strokeDasharray="3 3" />
          <XAxis dataKey="relSec" stroke="#64748b" fontSize={11} />
          <YAxis yAxisId="left" stroke="#64748b" fontSize={11} />
          <YAxis yAxisId="right" orientation="right" stroke="#64748b" fontSize={11} />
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
            yAxisId="left"
            type="monotone"
            dataKey="pps"
            name="Packets / s"
            stroke="#60a5fa"
            strokeWidth={2}
            dot={false}
            isAnimationActive={false}
          />
          <Line
            yAxisId="right"
            type="monotone"
            dataKey="kbps"
            name="kbps"
            stroke="#94a3b8"
            strokeWidth={1.75}
            dot={false}
            isAnimationActive={false}
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}
