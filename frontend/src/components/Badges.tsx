import type {
  DataOrigin,
  EvidenceLevel,
  SessionStatus,
  Severity,
} from "../types/umbra";

const SEVERITY_STYLES: Record<Severity, string> = {
  low: "border-slate-600 bg-slate-800/80 text-slate-200",
  medium: "border-amber-700/80 bg-amber-950/60 text-amber-200",
  high: "border-orange-700/80 bg-orange-950/60 text-orange-200",
  critical: "border-rose-700/80 bg-rose-950/70 text-rose-200",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] font-medium uppercase tracking-wide ${SEVERITY_STYLES[severity]}`}
    >
      {severity}
    </span>
  );
}

const ORIGIN_META: Record<DataOrigin, { label: string; style: string }> = {
  REAL_CAPTURE: {
    label: "REAL",
    style: "border-sky-700/70 bg-sky-950/50 text-sky-200",
  },
  SYNTHETIC: {
    label: "SYNTHETIC",
    style: "border-amber-700/70 bg-amber-950/50 text-amber-200",
  },
  LIVE: {
    label: "LIVE",
    style: "border-emerald-700/70 bg-emerald-950/50 text-emerald-200",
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
  observed: "border-emerald-800/80 bg-emerald-950/50 text-emerald-200",
  indicator: "border-sky-800/80 bg-sky-950/50 text-sky-200",
  inferred: "border-amber-800/80 bg-amber-950/50 text-amber-200",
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

const STATUS_STYLES: Record<SessionStatus, string> = {
  queued: "border-slate-700 bg-slate-800/70 text-slate-300",
  running: "border-emerald-700/70 bg-emerald-950/50 text-emerald-200",
  paused: "border-amber-700/70 bg-amber-950/50 text-amber-200",
  completed: "border-sky-700/70 bg-sky-950/50 text-sky-200",
  stopped: "border-slate-600 bg-slate-800/80 text-slate-300",
  failed: "border-rose-700/70 bg-rose-950/60 text-rose-200",
};

export function SessionStatusBadge({ status }: { status: SessionStatus }) {
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] uppercase ${STATUS_STYLES[status]}`}
    >
      {status}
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
    clamped >= 0.8
      ? "bg-orange-400"
      : clamped >= 0.6
        ? "bg-amber-400"
        : "bg-slate-400";

  return (
    <div className={compact ? "flex items-center gap-2" : "space-y-1"}>
      <div className="flex items-center justify-between gap-2 text-xs font-mono tabular-nums">
        {!compact ? <span className="text-slate-400">Indicator Confidence</span> : null}
        <span className="text-slate-200">
          {clamped.toFixed(2)} ({pct}%)
        </span>
      </div>
      <div className="h-1.5 w-24 sm:w-full overflow-hidden rounded-full bg-[#1d2633]">
        <div className={`h-full ${barColor}`} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}
