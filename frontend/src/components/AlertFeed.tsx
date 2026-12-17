import { Link } from "react-router";
import type { Alert } from "../types/umbra";
import { formatIsoTimestamp } from "../utils/format";
import { ConfidenceMeter, DataOriginBadge, SeverityBadge } from "./Badges";
import { EmptyState } from "./EmptyState";

interface AlertFeedProps {
  alerts: Alert[];
  loading?: boolean;
  error?: string | null;
}

export function AlertFeed({ alerts, loading = false, error = null }: AlertFeedProps) {
  if (loading && alerts.length === 0) {
    return (
      <div className="rounded border border-[#26303d] bg-[#0f141b] p-6 text-sm text-slate-400">
        Loading alerts...
      </div>
    );
  }

  if (error) {
    return (
      <div className="rounded border border-rose-800/70 bg-[#141118] p-4 font-mono text-xs text-rose-300">
        Failed to load alerts: {error}
      </div>
    );
  }

  if (alerts.length === 0) {
    return (
      <EmptyState
        title="No alerts recorded for this session"
        description="Detectors emit alerts only when live or replayed packet streams exhibit suspicious indicators exceeding configured thresholds."
      />
    );
  }

  return (
    <div className="divide-y divide-[#1e2733] rounded-lg border border-[#26303d] bg-[#11161d]">
      {alerts.map((alert) => (
        <Link
          key={alert.alert_id}
          to={`/alerts/${encodeURIComponent(alert.alert_id)}`}
          className="block px-4 py-3.5 hover:bg-[#161d27] transition-colors"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={alert.severity} />
              <DataOriginBadge origin={alert.data_origin} />
              <span className="font-mono text-xs font-semibold uppercase tracking-wide text-slate-100">
                {alert.threat_class}
              </span>
              <span className="font-mono text-xs text-slate-400">
                {alert.src_ip ?? "*"} → {alert.dst_ip ?? "*"}
                {alert.dst_port ? `:${alert.dst_port}` : ""}
              </span>
            </div>
            <div className="flex items-center gap-4">
              <ConfidenceMeter confidence={alert.confidence} compact />
              <span className="font-mono text-[11px] text-slate-500">
                {formatIsoTimestamp(alert.timestamp)}
              </span>
            </div>
          </div>
          <p className="mt-1.5 text-xs text-slate-300">{alert.explanation}</p>
          {alert.visibility_notes.length > 0 ? (
            <p className="mt-1 font-mono text-[11px] text-amber-300/90">
              Visibility note: {alert.visibility_notes[0]}
            </p>
          ) : null}
        </Link>
      ))}
    </div>
  );
}
