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
import { TOKENS, TOOLTIP_STYLE } from "../theme/tokens";
import type { EvidenceItem } from "../types/umbra";

export function FeatureThresholdChart({ evidence }: { evidence: EvidenceItem[] }) {
  const numericItems = evidence.filter(
    (item) => typeof item.value === "number" && typeof item.threshold === "number"
  );

  if (numericItems.length === 0) {
    return (
      <div className="flex h-48 items-center justify-center rounded border border-dashed border-[#283446] text-xs text-[#7c8ba1]">
        No numeric feature-vs-threshold pairs on this alert.
      </div>
    );
  }

  const chartData = numericItems.map((item) => {
    const val = Number(item.value);
    const thr = Number(item.threshold);
    const denom = thr !== 0 ? Math.abs(thr) : 1;
    return {
      feature: item.feature,
      observedRatio: Number((val / denom).toFixed(2)),
      thresholdRatio: thr !== 0 ? 1.0 : 0.0,
      rawObserved: val,
      rawThreshold: thr,
    };
  });

  return (
    <div className="space-y-2">
      <div className="h-56 w-full">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={chartData} margin={{ top: 8, right: 16, left: 0, bottom: 4 }}>
            <CartesianGrid stroke={TOKENS.chart.grid} strokeDasharray="3 3" vertical={false} />
            <XAxis
              dataKey="feature"
              stroke={TOKENS.chart.axis}
              fontSize={11}
              tickLine={false}
              axisLine={{ stroke: TOKENS.border.default }}
            />
            <YAxis
              stroke={TOKENS.chart.axis}
              fontSize={11}
              tickLine={false}
              axisLine={false}
            />
            <Tooltip
              contentStyle={TOOLTIP_STYLE}
              formatter={(value: number, name: string, item) => {
                const payload = item?.payload as
                  | { rawObserved?: number; rawThreshold?: number }
                  | undefined;
                if (name === "Observed / Threshold") {
                  return [`${value}x (raw: ${payload?.rawObserved ?? value})`, name];
                }
                return [`${value}x (raw: ${payload?.rawThreshold ?? value})`, name];
              }}
            />
            <Legend wrapperStyle={{ fontSize: "11px", color: TOKENS.text.secondary }} />
            <Bar
              dataKey="observedRatio"
              name="Observed / Threshold"
              fill="#d97706"
              radius={[3, 3, 0, 0]}
              isAnimationActive={false}
            />
            <Bar
              dataKey="thresholdRatio"
              name="Threshold Baseline (1.0x)"
              fill="#475569"
              radius={[3, 3, 0, 0]}
              isAnimationActive={false}
            />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <p className="text-[11px] text-[#7c8ba1]">
        Values are shown as multiples of each feature&apos;s threshold (1.0x = threshold) so metrics with different units share one axis. Hover bars for raw values.
      </p>
    </div>
  );
}
