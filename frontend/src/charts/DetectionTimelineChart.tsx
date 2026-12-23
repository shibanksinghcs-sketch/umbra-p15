import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { THREAT_CLASS_COLORS, TOKENS, TOOLTIP_STYLE } from "../theme/tokens";
import type { Alert, ThreatClass } from "../types/umbra";

const ALL_CLASSES: ThreatClass[] = [
  "ddos",
  "scanning",
  "beaconing",
  "dga_dns",
  "exfiltration",
  "encrypted_malware",
];

function bucketTime(alert: Alert): number {
  if (typeof alert.first_evidence_ts === "number" && Number.isFinite(alert.first_evidence_ts)) {
    return Math.floor(alert.first_evidence_ts / 10) * 10;
  }
  const ms = Date.parse(alert.timestamp);
  if (!Number.isNaN(ms)) {
    return Math.floor(ms / 10_000) * 10;
  }
  return 0;
}

export function DetectionTimelineChart({ alerts }: { alerts: Alert[] }) {
  if (alerts.length === 0) {
    return (
      <div className="flex h-52 items-center justify-center rounded border border-dashed border-[#283446] text-xs text-[#7c8ba1]">
        No alert detections to plot yet.
      </div>
    );
  }

  const buckets = new Map<number, Record<string, number>>();
  const seenClasses = new Set<ThreatClass>();

  for (const alert of alerts) {
    const key = bucketTime(alert);
    let row = buckets.get(key);
    if (!row) {
      row = {};
      buckets.set(key, row);
    }
    row[alert.threat_class] = (row[alert.threat_class] ?? 0) + 1;
    seenClasses.add(alert.threat_class);
  }

  const sortedKeys = Array.from(buckets.keys()).sort((a, b) => a - b);
  const base = sortedKeys[0];
  const chartData = sortedKeys.map((k) => {
    const label = sortedKeys.length === 1 ? "t+0s" : `+${Math.max(0, k - base)}s`;
    return {
      bucket: label,
      ...(buckets.get(k) ?? {}),
    };
  });

  const activeClasses = ALL_CLASSES.filter((c) => seenClasses.has(c));

  return (
    <div className="h-52 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={chartData} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
          <CartesianGrid stroke={TOKENS.chart.grid} strokeDasharray="3 3" vertical={false} />
          <XAxis
            dataKey="bucket"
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
          <Legend wrapperStyle={{ fontSize: "11px", color: TOKENS.text.secondary }} />
          {activeClasses.map((cls) => (
            <Bar
              key={cls}
              dataKey={cls}
              name={cls}
              stackId="alerts"
              fill={THREAT_CLASS_COLORS[cls]}
              isAnimationActive={false}
            />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
