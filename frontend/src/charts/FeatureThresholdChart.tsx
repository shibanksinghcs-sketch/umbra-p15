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
import type { EvidenceItem } from "../types/umbra";

export function FeatureThresholdChart({ evidence }: { evidence: EvidenceItem[] }) {
  const numericItems = evidence.filter(
    (item) => typeof item.value === "number" && typeof item.threshold === "number"
  );

  if (numericItems.length === 0) {
    return (
      <div className="flex h-48 items-center justify-center rounded border border-dashed border-[#26303d] text-xs text-slate-500">
        No numeric feature-vs-threshold pairs on this alert.
      </div>
    );
  }

  // Normalize each pair to threshold = 1.0 (when threshold > 0) so mixed scales plot legibly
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
            <CartesianGrid stroke="#1e2733" strokeDasharray="3 3" />
            <XAxis dataKey="feature" stroke="#64748b" fontSize={11} />
            <YAxis stroke="#64748b" fontSize={11} />
            <Tooltip
              contentStyle={{
                backgroundColor: "#0f141b",
                borderColor: "#2b3746",
                color: "#e2e8f0",
                fontSize: "12px",
              }}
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
            <Legend wrapperStyle={{ fontSize: "12px" }} />
            <Bar
              dataKey="observedRatio"
              name="Observed / Threshold"
              fill="#d97706"
              isAnimationActive={false}
            />
            <Bar
              dataKey="thresholdRatio"
              name="Threshold Baseline (1.0x)"
              fill="#475569"
              isAnimationActive={false}
            />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <p className="text-[11px] text-slate-500">
        Values are shown as multiples of each feature&apos;s threshold (1.0x = threshold) so metrics with different units share one axis. Hover bars for raw values.
      </p>
    </div>
  );
}
