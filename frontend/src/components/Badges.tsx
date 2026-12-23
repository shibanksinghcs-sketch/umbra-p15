import { SEVERITY_COLORS } from "../theme/tokens";
import type {
  DataOrigin,
  EvidenceLevel,
  SessionStatus,
  Severity,
} from "../types/umbra";

export function SeverityBadge({ severity }: { severity: Severity }) {
  const meta = SEVERITY_COLORS[severity];
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] font-medium uppercase tracking-wide ${meta.badge}`}
    >
      {severity}
    </span>
  );
}

const ORIGIN_META: Record<DataOrigin, { label: string; style: string }> = {
  REAL_CAPTURE: {
    label: "REAL",
    style: "border-[#1d4ed8] bg-[#17253a] text-[#93c5fd]",
  },
  SYNTHETIC: {
    label: "SYNTHETIC",
    style: "border-[#b45309] bg-[#2a1f0b] text-[#fde68a]",
  },
  LIVE: {
    label: "LIVE",
    style: "border-[#2f6f52] bg-[#10241b] text-[#bbf7d0]",
  },
};

export function DataOriginBadge({ origin }: { origin: DataOrigin }) {
  const meta = ORIGIN_META[origin];
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] font-medium tracking-wide ${meta.style}`}
      title={`Data origin: ${origin}`}
    >
      {meta.label}
    </span>
  );
}

const EVIDENCE_LEVEL_STYLES: Record<EvidenceLevel, string> = {
  observed: "border-[#2f6f52] bg-[#10241b] text-[#bbf7d0]",
  indicator: "border-[#1d4ed8] bg-[#17253a] text-[#93c5fd]",
  inferred: "border-[#b45309] bg-[#2a1f0b] text-[#fde68a]",
};

export function EvidenceLevelBadge({ level }: { level: EvidenceLevel }) {
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] uppercase ${EVIDENCE_LEVEL_STYLES[level]}`}
    >
      {level}
    </span>
  );
}

const STATUS_META: Record<SessionStatus, { label: string; style: string }> = {
  queued: { label: "queued", style: "border-[#36465d] bg-[#161d27] text-[#a8b5c6]" },
  running: { label: "running", style: "border-[#2f6f52] bg-[#10241b] text-[#bbf7d0]" },
  paused: { label: "paused", style: "border-[#b45309] bg-[#2a1f0b] text-[#fde68a]" },
  completed: { label: "finished", style: "border-[#1d4ed8] bg-[#17253a] text-[#93c5fd]" },
  stopped: { label: "finished", style: "border-[#475569] bg-[#1e293b] text-[#cbd5e1]" },
  failed: { label: "failed", style: "border-[#b91c1c] bg-[#2b1114] text-[#fecaca]" },
};

export function SessionStatusBadge({ status }: { status: SessionStatus }) {
  const meta = STATUS_META[status];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[11px] uppercase ${meta.style}`}
      title={`Session status: ${status}`}
    >
      <span
        className={`inline-block h-1.5 w-1.5 rounded-full ${
          status === "running"
            ? "bg-[#4ade80]"
            : status === "paused"
              ? "bg-[#fbbf24]"
              : status === "failed"
                ? "bg-[#f87171]"
                : status === "completed"
                  ? "bg-[#60a5fa]"
                  : "bg-[#94a3b8]"
        }`}
      />
      {meta.label}
    </span>
  );
}

export function ProtocolChip({ protocol }: { protocol: string }) {
  const p = protocol.toUpperCase();
  const style =
    p === "TCP"
      ? "border-[#2d4a6b] bg-[#132030] text-[#93c5fd]"
      : p === "UDP"
        ? "border-[#3b4d63] bg-[#18212d] text-[#cbd5e1]"
        : "border-[#475569] bg-[#1a222d] text-[#a8b5c6]";
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase tracking-wide ${style}`}
    >
      {p}
    </span>
  );
}

export function ConfidenceMeter({
  confidence,
  compact = false,
}: {
  confidence: number;
  compact?: boolean;
}) {
  const clamped = Math.max(0, Math.min(1, confidence));
  const pct = Math.round(clamped * 100);
  const barColor =
    clamped >= 0.85
      ? "bg-[#dc2626]"
      : clamped >= 0.7
        ? "bg-[#ea580c]"
        : clamped >= 0.5
          ? "bg-[#d97706]"
          : "bg-[#64748b]";

  return (
    <div className={compact ? "flex items-center gap-2.5" : "space-y-1.5"}>
      <div className="flex items-center justify-between gap-2 text-xs font-mono tabular-nums">
        {!compact ? <span className="text-[#a8b5c6]">Indicator Confidence</span> : null}
        <span className="text-[#eef2f7]">
          {clamped.toFixed(2)} ({pct}%)
        </span>
      </div>
      <div
        className={`h-1.5 overflow-hidden rounded-sm bg-[#1d2633] ${
          compact ? "w-20" : "w-full"
        }`}
        aria-hidden="true"
      >
        <div className={`h-full ${barColor}`} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}
