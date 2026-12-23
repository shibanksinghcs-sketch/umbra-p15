import type { Severity, ThreatClass } from "../types/umbra";

/**
 * Single source of truth for JS/Recharts design tokens matching src/index.css.
 * Dark layered blue-grey surfaces, thin 1px borders, ONE primary accent (#3b82f6).
 */
export const TOKENS = {
  bg: {
    canvas: "#0a0e13",
    panel: "#10151d",
    raised: "#161d27",
    overlay: "#1d2633",
  },
  border: {
    subtle: "#1f2836",
    default: "#283446",
    strong: "#36465d",
  },
  text: {
    primary: "#eef2f7",
    secondary: "#a8b5c6",
    muted: "#7c8ba1",
  },
  accent: {
    base: "#3b82f6",
    text: "#60a5fa",
    muted: "#1e3a5f",
  },
  chart: {
    grid: "#1f2836",
    axis: "#7c8ba1",
    secondarySeries: "#64748b",
    tertiarySeries: "#475569",
  },
} as const;

export const SEVERITY_COLORS: Record<
  Severity,
  { hex: string; textHex: string; badge: string; borderLeft: string }
> = {
  low: {
    hex: "#64748b",
    textHex: "#cbd5e1",
    badge: "border-[#475569] bg-[#1e293b] text-[#cbd5e1]",
    borderLeft: "border-l-[#64748b]",
  },
  medium: {
    hex: "#d97706",
    textHex: "#fbbf24",
    badge: "border-[#b45309] bg-[#2a1f0b] text-[#fde68a]",
    borderLeft: "border-l-[#d97706]",
  },
  high: {
    hex: "#ea580c",
    textHex: "#fb923c",
    badge: "border-[#c2410c] bg-[#2b170b] text-[#fed7aa]",
    borderLeft: "border-l-[#ea580c]",
  },
  critical: {
    hex: "#dc2626",
    textHex: "#f87171",
    badge: "border-[#b91c1c] bg-[#2b1114] text-[#fecaca]",
    borderLeft: "border-l-[#dc2626]",
  },
};

export const THREAT_CLASS_COLORS: Record<ThreatClass, string> = {
  ddos: "#dc2626",
  scanning: "#ea580c",
  beaconing: "#d97706",
  dga_dns: "#3b82f6",
  exfiltration: "#94a3b8",
  encrypted_malware: "#64748b",
};

export const TOOLTIP_STYLE = {
  backgroundColor: TOKENS.bg.raised,
  borderColor: TOKENS.border.default,
  borderRadius: "6px",
  color: TOKENS.text.primary,
  fontSize: "12px",
  fontFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
} as const;
