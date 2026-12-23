import { AlertTriangle, ChevronRight } from "lucide-react";
import { Link } from "react-router";
import { SEVERITY_COLORS } from "../theme/tokens";
import type { Alert } from "../types/umbra";
import { formatIsoTimestamp } from "../utils/format";
import { ConfidenceMeter, DataOriginBadge, SeverityBadge } from "./Badges";
import { EmptyState } from "./EmptyState";
import { SkeletonTable } from "./Skeleton";

interface AlertFeedProps {
  alerts: Alert[];
  loading?: boolean;
  error?: string | null;
  recentIds?: ReadonlySet<string>;
}

export function AlertFeed({
  alerts,
  loading = false,
  error = null,
  recentIds,
}: AlertFeedProps) {
  if (loading && alerts.length === 0) {
    return <SkeletonTable rows={4} />;
  }

  if (error) {
    return (
      <div className="rounded-md border border-[#b91c1c] bg-[#211013] p-4 font-mono text-xs text-[#fecaca]">
        Failed to load alerts: {error}
      </div>
    );
  }

  if (alerts.length === 0) {
    return (
      <EmptyState
        title="No alerts recorded for this session"
        description="Start a replay to stream traffic through the detectors. Alerts appear here only when processed packets cross configured indicator thresholds."
        actionLabel="Start a replay"
        actionTo="/analysis"
      />
    );
  }

  return (
    <div className="divide-y divide-[#1f2836] rounded-lg border border-[#1f2836] bg-[#10151d] overflow-hidden">
      {alerts.map((alert) => {
        const sevMeta = SEVERITY_COLORS[alert.severity];
        const isNew = recentIds?.has(alert.alert_id) ?? false;
        return (
          <Link
            key={alert.alert_id}
            to={`/alerts/${encodeURIComponent(alert.alert_id)}`}
            className={[
              "block border-l-4 px-4 py-3 transition-colors group",
              sevMeta.borderLeft,
              isNew
                ? "bg-[#17253a] hover:bg-[#1d2e47]"
                : "bg-[#10151d] hover:bg-[#161d27]",
            ].join(" ")}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <SeverityBadge severity={alert.severity} />
                <DataOriginBadge origin={alert.data_origin} />
                <span className="font-mono text-xs font-semibold uppercase tracking-wide text-[#eef2f7]">
                  {alert.threat_class}
                </span>
                <span className="font-mono text-xs text-[#a8b5c6] truncate">
                  {alert.src_ip ?? "*"} → {alert.dst_ip ?? "*"}
                  {alert.dst_port ? `:${alert.dst_port}` : ""}
                </span>
              </div>
              <div className="flex items-center gap-3 shrink-0">
                <ConfidenceMeter confidence={alert.confidence} compact />
                <span className="hidden sm:inline font-mono text-[11px] text-[#7c8ba1]">
                  {formatIsoTimestamp(alert.timestamp)}
                </span>
                <ChevronRight
                  className="h-3.5 w-3.5 text-[#7c8ba1] group-hover:text-[#eef2f7]"
                  aria-hidden="true"
                />
              </div>
            </div>
            <p className="mt-1.5 text-xs text-[#a8b5c6] line-clamp-2">{alert.explanation}</p>
            {alert.visibility_notes.length > 0 ? (
              <p className="mt-1.5 flex items-center gap-1.5 font-mono text-[11px] text-[#fbbf24]">
                <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
                <span className="truncate">Visibility note: {alert.visibility_notes[0]}</span>
              </p>
            ) : null}
          </Link>
        );
      })}
    </div>
  );
}
