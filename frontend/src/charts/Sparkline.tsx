import { Line, LineChart, ResponsiveContainer } from "recharts";
import { TOKENS } from "../theme/tokens";

interface SparklineProps {
  values: number[];
  color?: string;
}

export function Sparkline({ values, color = TOKENS.accent.base }: SparklineProps) {
  if (values.length < 2) {
    return (
      <div className="h-7 w-full flex items-end" aria-hidden="true">
        <div className="h-px w-full bg-[#1f2836]" />
      </div>
    );
  }
  const data = values.map((v, i) => ({ i, v }));
  return (
    <div className="h-7 w-full" aria-hidden="true">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 2, right: 0, left: 0, bottom: 2 }}>
          <Line
            type="monotone"
            dataKey="v"
            stroke={color}
            strokeWidth={1.5}
            dot={false}
            isAnimationActive={false}
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}
