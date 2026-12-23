import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { SEVERITY_COLORS, TOKENS, TOOLTIP_STYLE } from "../theme/tokens";
import type { Severity } from "../types/umbra";

export function ProtocolMixChart({ mix }: { mix: Record<string, number> }) {
  const entries = Object.entries(mix)
    .map(([name, packets]) => ({ name, packets }))
    .sort((a, b) => b.packets - a.packets);

  if (entries.length === 0) {
    return (
      <div className="flex h-48 items-center justify-center rounded border border-dashed border-[#283446] text-xs text-[#7c8ba1]">
        No protocol counts recorded yet.
      </div>
    );
  }

  return (
    <div className="h-48 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={entries} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
          <CartesianGrid stroke={TOKENS.chart.grid} strokeDasharray="3 3" vertical={false} />
          <XAxis
            dataKey="name"
            stroke={TOKENS.chart.axis}
            fontSize={11}
            tickLine={false}
            axisLine={{ stroke: TOKENS.border.default }}
          />
          <YAxis
            stroke={TOKENS.chart.axis}
            fontSize={11}
            allowDecimals={false}
            tickLine={false}
            axisLine={false}
          />
          <Tooltip contentStyle={TOOLTIP_STYLE} />
          <Bar
            dataKey="packets"
            name="Packets"
            fill={TOKENS.chart.secondarySeries}
            radius={[3, 3, 0, 0]}
            isAnimationActive={false}
          />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function SeverityDistributionChart({
  distribution,
}: {
  distribution: Record<string, number>;
}) {
  const order: Severity[] = ["low", "medium", "high", "critical"];
  const entries = order.map((sev) => ({
    name: sev.toUpperCase(),
    key: sev,
    count: distribution[sev] ?? 0,
  }));
  const hasAny = entries.some((d) => d.count > 0);

  if (!hasAny) {
    return (
      <div className="flex h-48 items-center justify-center rounded border border-dashed border-[#283446] text-xs text-[#7c8ba1]">
        No alerts emitted for this session.
      </div>
    );
  }

  return (
    <div className="h-48 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={entries} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
          <CartesianGrid stroke={TOKENS.chart.grid} strokeDasharray="3 3" vertical={false} />
          <XAxis
            dataKey="name"
            stroke={TOKENS.chart.axis}
            fontSize={11}
            tickLine={false}
            axisLine={{ stroke: TOKENS.border.default }}
          />
          <YAxis
            stroke={TOKENS.chart.axis}
            fontSize={11}
            allowDecimals={false}
            tickLine={false}
            axisLine={false}
          />
          <Tooltip contentStyle={TOOLTIP_STYLE} />
          <Bar dataKey="count" name="Alerts" radius={[3, 3, 0, 0]} isAnimationActive={false}>
            {entries.map((entry) => (
              <Cell key={entry.key} fill={SEVERITY_COLORS[entry.key].hex} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
