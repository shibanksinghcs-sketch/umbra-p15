import { ArrowLeft, CheckSquare, EyeOff, Info, Square } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useParams } from "react-router";
import { fetchAlert, fetchAlerts, fetchFlows } from "../api/client";
import { FeatureThresholdChart } from "../charts/FeatureThresholdChart";
import { AlertFeed } from "../components/AlertFeed";
import {
  DataOriginBadge,
  EvidenceLevelBadge,
  ProtocolChip,
  SeverityBadge,
} from "../components/Badges";
import { EmptyState } from "../components/EmptyState";
import { SkeletonPanel, SkeletonTable } from "../components/Skeleton";
import type { Alert, FlowSummaryItem } from "../types/umbra";
import { formatBytes, formatEpochSeconds, formatIsoTimestamp } from "../utils/format";

function SegmentedConfidenceGauge({ confidence }: { confidence: number }) {
  const clamped = Math.max(0, Math.min(1, confidence));
  const pct = Math.round(clamped * 100);
  const segments = 20;
  const filled = Math.round(clamped * segments);
  const activeColor =
    clamped >= 0.85
      ? "bg-[#dc2626]"
      : clamped >= 0.7
        ? "bg-[#ea580c]"
        : clamped >= 0.5
          ? "bg-[#d97706]"
          : "bg-[#64748b]";

  return (
    <div className="space-y-2">
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-xs text-[#a8b5c6]">Indicator Confidence</span>
        <span className="font-mono text-lg font-semibold tabular-nums text-[#eef2f7]">
          {clamped.toFixed(2)}{" "}
          <span className="text-xs font-normal text-[#7c8ba1]">({pct}%)</span>
        </span>
      </div>
      <div
        className="grid grid-cols-20 gap-0.5"
        role="progressbar"
        aria-valuenow={pct}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label="Indicator confidence score"
      >
        {Array.from({ length: segments }).map((_, idx) => (
          <div
            key={idx}
            className={`h-2.5 rounded-[1px] ${idx < filled ? activeColor : "bg-[#1d2633]"}`}
          />
        ))}
      </div>
    </div>
  );
}

function MiniThresholdBar({
  value,
  threshold,
}: {
  value: number | string | boolean;
  threshold: number | string | boolean;
}) {
  if (typeof value !== "number" || typeof threshold !== "number") {
    return <span className="font-mono text-[11px] text-[#7c8ba1]">non-numeric</span>;
  }
  const maxVal = Math.max(Math.abs(value), Math.abs(threshold), 1e-9);
  const valPct = Math.min(100, Math.round((Math.abs(value) / (maxVal * 1.15)) * 100));
  const thrPct = Math.min(100, Math.round((Math.abs(threshold) / (maxVal * 1.15)) * 100));
  return (
    <div className="w-28 space-y-1" title={`Value: ${value} vs Threshold: ${threshold}`}>
      <div className="relative h-2 w-full rounded-sm bg-[#161d27] overflow-hidden">
        <div className="h-full bg-[#3b82f6]" style={{ width: `${valPct}%` }} />
        <div
          className="absolute inset-y-0 w-0.5 bg-[#fbbf24]"
          style={{ left: `${thrPct}%` }}
        />
      </div>
      <div className="flex justify-between font-mono text-[10px] text-[#7c8ba1]">
        <span>val</span>
        <span>thr</span>
      </div>
    </div>
  );
}

export function AlertDetailPage() {
  const { id } = useParams<{ id?: string }>();
  const [alert, setAlert] = useState<Alert | null>(null);
  const [recentAlerts, setRecentAlerts] = useState<Alert[]>([]);
  const [relatedFlows, setRelatedFlows] = useState<FlowSummaryItem[]>([]);
  const [checkedSteps, setCheckedSteps] = useState<Set<number>>(new Set());
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setCheckedSteps(new Set());
  }, [id]);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);

    if (!id) {
      fetchAlerts({ limit: 40 }, controller.signal)
        .then((res) => {
          setRecentAlerts(res.items);
          setAlert(null);
        })
        .catch((err: unknown) => {
          if (err instanceof DOMException && err.name === "AbortError") return;
          setError(err instanceof Error ? err.message : "Failed to fetch alerts");
        })
        .finally(() => setLoading(false));
      return () => controller.abort();
    }

    fetchAlert(id, controller.signal)
      .then(async (loaded) => {
        setAlert(loaded);
        const queryIp =
          loaded.src_ip && loaded.src_ip !== "multiple"
            ? loaded.src_ip
            : loaded.dst_ip && loaded.dst_ip !== "multiple"
              ? loaded.dst_ip
              : undefined;
        const flowRes = await fetchFlows(
          { session_id: loaded.session_id, ip: queryIp, limit: 50 },
          controller.signal
        );
        const flowIdSet = new Set(loaded.flow_ids);
        const matched =
          flowIdSet.size > 0
            ? flowRes.items.filter((f) => flowIdSet.has(f.flow_id))
            : flowRes.items;
        setRelatedFlows(matched.length > 0 ? matched : flowRes.items.slice(0, 15));
      })
      .catch((err: unknown) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setAlert(null);
        setError(err instanceof Error ? err.message : "Failed to load alert");
      })
      .finally(() => setLoading(false));

    return () => controller.abort();
  }, [id]);

  const toggleStep = (idx: number) => {
    setCheckedSteps((prev) => {
      const next = new Set(prev);
      if (next.has(idx)) next.delete(idx);
      else next.add(idx);
      return next;
    });
  };

  if (!id) {
    return (
      <div className="space-y-5">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#eef2f7]">
            Alert Detail Inspector
          </h1>
          <p className="mt-0.5 text-xs text-[#a8b5c6]">
            Select an alert below to review weighted indicators, value-vs-threshold bars, evidence timeline, and unidirectional visibility notes.
          </p>
        </div>
        <AlertFeed alerts={recentAlerts} loading={loading} error={error} />
      </div>
    );
  }

  if (loading) {
    return (
      <div className="space-y-4">
        <SkeletonPanel heightClass="h-40" />
        <SkeletonTable rows={5} />
      </div>
    );
  }

  if (error || !alert) {
    return (
      <EmptyState
        title={`Unable to load alert ${id}`}
        description={error ?? "The requested alert ID was not found in storage."}
        actionLabel="Back to Dashboard"
        actionTo="/"
      />
    );
  }

  const signalEntries = Object.entries(alert.confidence_breakdown).filter(([k]) =>
    k.startsWith("signal:")
  );
  const firstEv = alert.first_evidence_ts;
  const lastEv = alert.last_evidence_ts;
  const spanSec = firstEv !== null && lastEv !== null ? Math.max(0, lastEv - firstEv) : null;

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <Link
          to="/"
          className="inline-flex items-center gap-1.5 text-xs text-[#a8b5c6] hover:text-[#eef2f7]"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          Back to Live Dashboard
        </Link>
        <span className="font-mono text-[11px] text-[#7c8ba1]">
          Alert ID: {alert.alert_id}
        </span>
      </div>

      {/* Header Summary */}
      <section className="rounded-lg border border-[#1f2836] bg-[#10151d] p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2 max-w-2xl">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={alert.severity} />
              <DataOriginBadge origin={alert.data_origin} />
              <ProtocolChip protocol={alert.protocol} />
              <h1 className="font-mono text-sm font-semibold uppercase tracking-wide text-[#eef2f7]">
                {alert.threat_class}
              </h1>
            </div>
            <p className="text-sm text-[#eef2f7] leading-relaxed">{alert.explanation}</p>
            <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-[#a8b5c6]">
              <span>Detector: {alert.detector}</span>
              <span>Model: {alert.model_version}</span>
              <span>Detected: {formatIsoTimestamp(alert.timestamp)}</span>
              <span>Latency: {alert.detection_latency_ms.toFixed(2)} ms</span>
            </div>
          </div>

          <div className="w-full sm:w-72 rounded-md border border-[#283446] bg-[#161d27] p-3.5">
            <SegmentedConfidenceGauge confidence={alert.confidence} />
          </div>
        </div>

        <p className="flex items-start gap-2 rounded-md border border-[#283446] bg-[#161d27] px-3 py-2 text-xs text-[#a8b5c6]">
          <Info className="h-4 w-4 shrink-0 text-[#60a5fa] mt-0.5" aria-hidden="true" />
          <span>
            Scores represent weighted <strong className="text-[#eef2f7]">suspicious indicators</strong>{" "}
            consistent with {alert.threat_class} — they are <strong className="text-[#eef2f7]">not</strong>{" "}
            proof or confirmation of an attack.
          </span>
        </p>

        <dl className="grid grid-cols-2 sm:grid-cols-4 gap-4 border-t border-[#1f2836] pt-4 text-xs">
          <div>
            <dt className="text-[#7c8ba1]">Source</dt>
            <dd className="mt-1 font-mono text-[#eef2f7]">
              {alert.src_ip ?? "—"}
              {alert.src_port !== null ? `:${alert.src_port}` : ""}
            </dd>
          </div>
          <div>
            <dt className="text-[#7c8ba1]">Destination</dt>
            <dd className="mt-1 font-mono text-[#eef2f7]">
              {alert.dst_ip ?? "—"}
              {alert.dst_port !== null ? `:${alert.dst_port}` : ""}
            </dd>
          </div>
          <div>
            <dt className="text-[#7c8ba1]">Session</dt>
            <dd className="mt-1 font-mono text-[#a8b5c6]">{alert.session_id}</dd>
          </div>
          <div>
            <dt className="text-[#7c8ba1]">Evidence Levels</dt>
            <dd className="mt-1 font-mono text-[#a8b5c6]">
              obs:{alert.evidence_level_summary.observed} / ind:
              {alert.evidence_level_summary.indicator} / inf:
              {alert.evidence_level_summary.inferred}
            </dd>
          </div>
        </dl>
      </section>

      {/* Distinct always-visible "What could not be observed" panel */}
      <section className="rounded-lg border border-[#b45309] bg-[#21190b] p-5">
        <div className="flex items-center gap-2">
          <EyeOff className="h-4 w-4 text-[#fbbf24] shrink-0" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-[#fde68a]">
            What could not be observed
          </h2>
        </div>
        {alert.visibility_notes.length === 0 ? (
          <p className="mt-2 text-xs text-[#e2e8f0]">
            All required evidence categories for this detector were observable in the captured stream.
          </p>
        ) : (
          <ul className="mt-2.5 list-disc pl-5 space-y-1.5 text-xs text-[#fde68a]/90">
            {alert.visibility_notes.map((note, idx) => (
              <li key={idx}>{note}</li>
            ))}
          </ul>
        )}
      </section>

      {/* Confidence Breakdown & Evidence Timeline */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-5 space-y-3">
          <h2 className="text-sm font-medium text-[#eef2f7]">Confidence Breakdown</h2>
          <dl className="grid grid-cols-3 gap-2.5 text-xs font-mono">
            <div className="rounded-md border border-[#283446] bg-[#161d27] p-2.5">
              <dt className="text-[#7c8ba1] text-[10px] uppercase">Raw Score</dt>
              <dd className="mt-1 text-[#eef2f7] tabular-nums">
                {(alert.confidence_breakdown.raw_score ?? alert.confidence).toFixed(4)}
              </dd>
            </div>
            <div className="rounded-md border border-[#283446] bg-[#161d27] p-2.5">
              <dt className="text-[#7c8ba1] text-[10px] uppercase">Visibility Factor</dt>
              <dd className="mt-1 text-[#eef2f7] tabular-nums">
                {(alert.confidence_breakdown.visibility_factor ?? 1.0).toFixed(4)}
              </dd>
            </div>
            <div className="rounded-md border border-[#283446] bg-[#161d27] p-2.5">
              <dt className="text-[#7c8ba1] text-[10px] uppercase">Discount</dt>
              <dd className="mt-1 text-[#fbbf24] tabular-nums">
                -{(alert.confidence_breakdown.visibility_discount ?? 0).toFixed(4)}
              </dd>
            </div>
          </dl>

          {signalEntries.length > 0 ? (
            <div className="space-y-2 pt-2">
              <div className="text-[11px] uppercase font-mono tracking-wide text-[#7c8ba1]">
                Weighted Signal Contributions
              </div>
              {signalEntries.map(([key, val]) => {
                const widthPct = Math.max(0, Math.min(100, Math.round(val * 100)));
                return (
                  <div key={key} className="space-y-1">
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="text-[#a8b5c6]">{key.replace("signal:", "")}</span>
                      <span className="text-[#eef2f7] tabular-nums">{val.toFixed(4)}</span>
                    </div>
                    <div className="h-1.5 w-full rounded-sm bg-[#161d27] overflow-hidden">
                      <div
                        className="h-full bg-[#3b82f6]"
                        style={{ width: `${widthPct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          ) : null}
        </div>

        <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-5 space-y-4">
          <h2 className="text-sm font-medium text-[#eef2f7]">Evidence Timeline</h2>
          <div className="relative pt-2 pb-1">
            <div className="h-2 rounded-sm bg-[#161d27] relative overflow-hidden">
              <div className="absolute inset-y-0 left-0 right-0 bg-[#3b82f6]/55" />
            </div>
            <div className="mt-3 grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs font-mono">
              <div className="rounded-md border border-[#283446] bg-[#161d27] p-2.5">
                <div className="text-[10px] uppercase text-[#7c8ba1]">First Evidence</div>
                <div className="mt-1 text-[#eef2f7]">{formatEpochSeconds(firstEv)}</div>
              </div>
              <div className="rounded-md border border-[#283446] bg-[#161d27] p-2.5">
                <div className="text-[10px] uppercase text-[#7c8ba1]">Last Evidence</div>
                <div className="mt-1 text-[#eef2f7]">{formatEpochSeconds(lastEv)}</div>
              </div>
            </div>
          </div>
          <dl className="grid grid-cols-2 gap-3 border-t border-[#1f2836] pt-3 text-xs font-mono">
            <div>
              <dt className="text-[#7c8ba1]">Evidence Span</dt>
              <dd className="mt-0.5 text-[#eef2f7] tabular-nums">
                {spanSec !== null ? `${spanSec.toFixed(2)} s` : "—"}
              </dd>
            </div>
            <div>
              <dt className="text-[#7c8ba1]">Contributing Flows</dt>
              <dd className="mt-0.5 text-[#eef2f7] tabular-nums">{alert.flow_ids.length}</dd>
            </div>
          </dl>
        </div>
      </section>

      {/* Evidence Table with Mini Value-vs-Threshold Bars */}
      <section className="rounded-lg border border-[#1f2836] bg-[#10151d] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-medium text-[#eef2f7]">
            Supporting Evidence ({alert.evidence.length})
          </h2>
          <div className="flex items-center gap-3 text-[11px] font-mono text-[#7c8ba1]">
            <span>observed: {alert.evidence_level_summary.observed}</span>
            <span>indicator: {alert.evidence_level_summary.indicator}</span>
            <span>inferred: {alert.evidence_level_summary.inferred}</span>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#283446] text-[#7c8ba1]">
              <tr>
                <th className="py-2 pr-4 font-medium">Feature</th>
                <th className="py-2 pr-4 font-medium">Level</th>
                <th className="py-2 pr-4 font-medium text-right">Value</th>
                <th className="py-2 pr-4 font-medium text-right">Threshold</th>
                <th className="py-2 pr-4 font-medium">Value vs Thr</th>
                <th className="py-2 font-medium">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1f2836]">
              {alert.evidence.map((ev, idx) => (
                <tr key={`${ev.feature}-${idx}`}>
                  <td className="py-2.5 pr-4 font-mono text-[#eef2f7]">{ev.feature}</td>
                  <td className="py-2.5 pr-4">
                    <EvidenceLevelBadge level={ev.evidence_level} />
                  </td>
                  <td className="py-2.5 pr-4 font-mono tabular-nums text-right text-[#eef2f7]">
                    {String(ev.value)}
                  </td>
                  <td className="py-2.5 pr-4 font-mono tabular-nums text-right text-[#a8b5c6]">
                    {String(ev.threshold)}
                  </td>
                  <td className="py-2.5 pr-4">
                    <MiniThresholdBar value={ev.value} threshold={ev.threshold} />
                  </td>
                  <td className="py-2.5 text-[#a8b5c6]">{ev.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="pt-4 border-t border-[#1f2836]">
          <h3 className="text-xs font-medium text-[#a8b5c6] mb-3">
            Feature vs Threshold Comparison (Normalized)
          </h3>
          <FeatureThresholdChart evidence={alert.evidence} />
        </div>
      </section>

      {/* Related Flows & Recommended Investigation Checklist */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 rounded-lg border border-[#1f2836] bg-[#10151d] p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-medium text-[#eef2f7]">
              Related Directional Flows
            </h2>
            <Link
              to={`/traffic?session_id=${encodeURIComponent(alert.session_id)}`}
              className="text-xs text-[#60a5fa] hover:underline"
            >
              Open in Traffic Explorer
            </Link>
          </div>
          {relatedFlows.length === 0 ? (
            <p className="text-xs text-[#7c8ba1]">
              No matching flow summaries found in storage for this alert.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#283446] text-[#7c8ba1]">
                  <tr>
                    <th className="py-2 pr-3 font-medium">Flow</th>
                    <th className="py-2 pr-3 font-medium">Proto</th>
                    <th className="py-2 pr-3 font-medium text-right">Packets</th>
                    <th className="py-2 pr-3 font-medium text-right">Bytes</th>
                    <th className="py-2 font-medium">Reverse Seen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1f2836] font-mono">
                  {relatedFlows.map((f) => (
                    <tr key={f.flow_id}>
                      <td className="py-2 pr-3 text-[#eef2f7]">
                        {f.src_ip}:{f.src_port} → {f.dst_ip}:{f.dst_port}
                      </td>
                      <td className="py-2 pr-3">
                        <ProtocolChip protocol={f.protocol} />
                      </td>
                      <td className="py-2 pr-3 text-right tabular-nums text-[#eef2f7]">
                        {f.packets.toLocaleString()}
                      </td>
                      <td className="py-2 pr-3 text-right tabular-nums text-[#a8b5c6]">
                        {formatBytes(f.bytes)}
                      </td>
                      <td className="py-2 text-[#a8b5c6]">{f.reverse_seen ? "yes" : "no"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-5 space-y-3">
          <h2 className="text-sm font-medium text-[#eef2f7]">
            Recommended Investigation Steps
          </h2>
          {alert.recommended_steps.length === 0 ? (
            <p className="text-xs text-[#7c8ba1]">No specific recommendations attached.</p>
          ) : (
            <ul className="space-y-2 text-xs">
              {alert.recommended_steps.map((step, idx) => {
                const done = checkedSteps.has(idx);
                return (
                  <li key={idx}>
                    <button
                      type="button"
                      onClick={() => toggleStep(idx)}
                      className="flex w-full items-start gap-2 rounded-md border border-[#1f2836] bg-[#161d27] px-2.5 py-2 text-left hover:border-[#283446]"
                    >
                      {done ? (
                        <CheckSquare
                          className="h-4 w-4 shrink-0 text-[#4ade80] mt-0.5"
                          aria-hidden="true"
                        />
                      ) : (
                        <Square
                          className="h-4 w-4 shrink-0 text-[#7c8ba1] mt-0.5"
                          aria-hidden="true"
                        />
                      )}
                      <span className={done ? "line-through text-[#7c8ba1]" : "text-[#eef2f7]"}>
                        {step}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </section>
    </div>
  );
}
