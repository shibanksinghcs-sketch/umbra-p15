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

const SEVERITY_BAR_COLORS: Record<string, string> = {
  low: "#64748b",
  medium: "#d97706",
  high: "#ea580c",
  critical: "#e11d48",
};

export function ProtocolMixChart({ mix }: { mix: Record<string, number> }) {
  const entries = Object.entries(mix).map(([name, packets]) => ({ name, packets }));
  if (entries.length === 0) {
    return (
      <div className="flex h-48 items-center justify-center rounded border border-dashed border-[#26303d] text-xs text-slate-500">
        No protocol counts recorded yet.
      </div>
    );
  }

  return (
    <div className="h-48 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={entries} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
          <CartesianGrid stroke="#1e2733" strokeDasharray="3 3" />
          <XAxis dataKey="name" stroke="#64748b" fontSize={11} />
          <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
          <Tooltip
            contentStyle={{
              backgroundColor: "#0f141b",
              borderColor: "#2b3746",
              color: "#e2e8f0",
              fontSize: "12px",
            }}
          />
          <Bar dataKey="packets" name="Packets" fill="#475569" isAnimationActive={false} />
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
  const order = ["low", "medium", "high", "critical"];
  const entries = order
    .map((sev) => ({ name: sev.toUpperCase(), key: sev, count: distribution[sev] ?? 0 }))
    .filter((d) => d.count > 0);

  if (entries.length === 0) {
    return (
      <div className="flex h-48 items-center justify-center rounded border border-dashed border-[#26303d] text-xs text-slate-500">
        No alerts emitted for this session.
      </div>
    );
  }

  return (
    <div className="h-48 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={entries} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
          <CartesianGrid stroke="#1e2733" strokeDasharray="3 3" />
          <XAxis dataKey="name" stroke="#64748b" fontSize={11} />
          <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
          <Tooltip
            contentStyle={{
              backgroundColor: "#0f141b",
              borderColor: "#2b3746",
              color: "#e2e8f0",
              fontSize: "12px",
            }}
          />
          <Bar dataKey="count" name="Alerts" isAnimationActive={false}>
            {entries.map((entry) => (
              <Cell
                key={entry.key}
                fill={SEVERITY_BAR_COLORS[entry.key] ?? "#64748b"}
              />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
