import { useEffect, useState } from "react";
import { Link, useParams } from "react-router";
import { fetchAlert, fetchAlerts, fetchFlows } from "../api/client";
import { FeatureThresholdChart } from "../charts/FeatureThresholdChart";
import { AlertFeed } from "../components/AlertFeed";
import {
  ConfidenceMeter,
  DataOriginBadge,
  EvidenceLevelBadge,
  SeverityBadge,
} from "../components/Badges";
import { EmptyState } from "../components/EmptyState";
import type { Alert, FlowSummaryItem } from "../types/umbra";
import { formatBytes, formatEpochSeconds, formatIsoTimestamp } from "../utils/format";

export function AlertDetailPage() {
  const { id } = useParams<{ id?: string }>();
  const [alert, setAlert] = useState<Alert | null>(null);
  const [recentAlerts, setRecentAlerts] = useState<Alert[]>([]);
  const [relatedFlows, setRelatedFlows] = useState<FlowSummaryItem[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);

    if (!id) {
      fetchAlerts({ limit: 25 }, controller.signal)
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

  if (!id) {
    return (
      <div className="space-y-6">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">Alert Inspector</h2>
          <p className="mt-1 text-sm text-slate-400">
            Select a recorded alert below to examine weighted indicators, evidence timeline, and unidirectional visibility notes.
          </p>
        </div>
        <AlertFeed alerts={recentAlerts} loading={loading} error={error} />
      </div>
    );
  }

  if (loading) {
    return (
      <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-8 text-sm text-slate-400">
        Loading alert {id}...
      </div>
    );
  }

  if (error || !alert) {
    return (
      <EmptyState
        title={`Unable to load alert ${id}`}
        description={error ?? "The requested alert ID was not found in storage."}
      />
    );
  }

  const signalEntries = Object.entries(alert.confidence_breakdown).filter(([k]) =>
    k.startsWith("signal:")
  );
  const firstEv = alert.first_evidence_ts;
  const lastEv = alert.last_evidence_ts;
  const spanSec =
    firstEv !== null && lastEv !== null ? Math.max(0, lastEv - firstEv) : null;

  return (
    <div className="space-y-6">
      {/* Header Summary */}
      <section className="rounded-lg border border-[#26303d] bg-[#11161d] p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <SeverityBadge severity={alert.severity} />
              <DataOriginBadge origin={alert.data_origin} />
              <span className="font-mono text-sm font-semibold uppercase tracking-wide text-slate-100">
                Suspicious indicators consistent with {alert.threat_class}
              </span>
            </div>
            <p className="text-sm text-slate-300">{alert.explanation}</p>
            <div className="flex flex-wrap gap-4 font-mono text-xs text-slate-400">
              <span>ID: {alert.alert_id}</span>
              <span>Session: {alert.session_id}</span>
              <span>Detector: {alert.detector} ({alert.model_version})</span>
              <span>Latency: {alert.detection_latency_ms.toFixed(2)} ms</span>
            </div>
          </div>

          <div className="w-full sm:w-64">
            <ConfidenceMeter confidence={alert.confidence} />
            <p className="mt-1.5 text-[11px] text-slate-500">
              Weighted indicator score discounted for missing one-way evidence; not deterministic proof.
            </p>
          </div>
        </div>

        <dl className="grid grid-cols-2 sm:grid-cols-4 gap-4 border-t border-[#1e2733] pt-4 text-xs">
          <div>
            <dt className="text-slate-400">Source IP</dt>
            <dd className="mt-1 font-mono text-slate-200">{alert.src_ip ?? "—"}</dd>
          </div>
          <div>
            <dt className="text-slate-400">Destination</dt>
            <dd className="mt-1 font-mono text-slate-200">
              {alert.dst_ip ?? "—"}
              {alert.dst_port ? `:${alert.dst_port}` : ""}
            </dd>
          </div>
          <div>
            <dt className="text-slate-400">Protocol</dt>
            <dd className="mt-1 font-mono text-slate-200">{alert.protocol}</dd>
          </div>
          <div>
            <dt className="text-slate-400">Emit Timestamp</dt>
            <dd className="mt-1 font-mono text-slate-200">
              {formatIsoTimestamp(alert.timestamp)}
            </dd>
          </div>
        </dl>
      </section>

      {/* Prominent Visibility Notes Box */}
      <section className="rounded-lg border border-amber-700/70 bg-amber-950/20 p-5">
        <h3 className="text-sm font-semibold text-amber-200">
          What could not be observed
        </h3>
        {alert.visibility_notes.length === 0 ? (
          <p className="mt-2 text-xs text-slate-300">
            All required evidence categories for this detector were observable in the captured stream.
          </p>
        ) : (
          <ul className="mt-2 list-disc pl-5 space-y-1 text-xs text-amber-100/90">
            {alert.visibility_notes.map((note, idx) => (
              <li key={idx}>{note}</li>
            ))}
          </ul>
        )}
      </section>

      {/* Confidence Breakdown & Evidence Timeline */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-5 space-y-3">
          <h3 className="text-sm font-medium text-slate-200">
            Confidence Breakdown
          </h3>
          <dl className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="rounded border border-[#1e2733] bg-[#0d1218] p-2.5">
              <dt className="text-slate-400">Raw Signal Score</dt>
              <dd className="mt-1 text-slate-100">
                {(alert.confidence_breakdown.raw_score ?? alert.confidence).toFixed(4)}
              </dd>
            </div>
            <div className="rounded border border-[#1e2733] bg-[#0d1218] p-2.5">
              <dt className="text-slate-400">Visibility Factor</dt>
              <dd className="mt-1 text-slate-100">
                {(alert.confidence_breakdown.visibility_factor ?? 1.0).toFixed(4)}
              </dd>
            </div>
          </dl>
          {signalEntries.length > 0 ? (
            <div className="space-y-1.5 pt-1">
              <div className="text-xs text-slate-400">Signal Contributions</div>
              {signalEntries.map(([key, val]) => (
                <div key={key} className="flex items-center justify-between text-xs font-mono">
                  <span className="text-slate-300">{key.replace("signal:", "")}</span>
                  <span className="text-slate-200 tabular-nums">{val.toFixed(4)}</span>
                </div>
              ))}
            </div>
          ) : null}
        </div>

        <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-5 space-y-3">
          <h3 className="text-sm font-medium text-slate-200">Evidence Timeline</h3>
          <div className="space-y-3 text-xs">
            <div className="flex items-center justify-between font-mono text-slate-300">
              <span>First Evidence: {formatEpochSeconds(firstEv)}</span>
              <span>Last Evidence: {formatEpochSeconds(lastEv)}</span>
            </div>
            <div className="relative h-3 rounded-full bg-[#1b2430] overflow-hidden">
              <div className="absolute inset-y-0 left-0 right-0 bg-sky-600/60" />
            </div>
            <div className="flex items-center justify-between font-mono text-[11px] text-slate-400">
              <span>
                Evidence Span: {spanSec !== null ? `${spanSec.toFixed(2)} s` : "—"}
              </span>
              <span>
                Contributing Flows: {alert.flow_ids.length}
              </span>
            </div>
          </div>
        </div>
      </section>

      {/* Evidence Table & Feature-vs-Threshold Chart */}
      <section className="rounded-lg border border-[#26303d] bg-[#11161d] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-medium text-slate-200">
            Supporting Evidence ({alert.evidence.length})
          </h3>
          <div className="flex items-center gap-2 text-xs font-mono text-slate-400">
            <span>observed: {alert.evidence_level_summary.observed}</span>
            <span>indicator: {alert.evidence_level_summary.indicator}</span>
            <span>inferred: {alert.evidence_level_summary.inferred}</span>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#26303d] text-slate-400">
              <tr>
                <th className="py-2 pr-4 font-medium">Feature</th>
                <th className="py-2 pr-4 font-medium">Level</th>
                <th className="py-2 pr-4 font-medium">Observed Value</th>
                <th className="py-2 pr-4 font-medium">Threshold</th>
                <th className="py-2 font-medium">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e2733]">
              {alert.evidence.map((ev, idx) => (
                <tr key={`${ev.feature}-${idx}`}>
                  <td className="py-2.5 pr-4 font-mono text-slate-200">{ev.feature}</td>
                  <td className="py-2.5 pr-4">
                    <EvidenceLevelBadge level={ev.evidence_level} />
                  </td>
                  <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-100">
                    {String(ev.value)}
                  </td>
                  <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-400">
                    {String(ev.threshold)}
                  </td>
                  <td className="py-2.5 text-slate-300">{ev.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="pt-2 border-t border-[#1e2733]">
          <h4 className="text-xs font-medium text-slate-300 mb-3">
            Feature vs Threshold Comparison
          </h4>
          <FeatureThresholdChart evidence={alert.evidence} />
        </div>
      </section>

      {/* Related Flows & Recommended Steps */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 rounded-lg border border-[#26303d] bg-[#11161d] p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-medium text-slate-200">
              Related Directional Flows
            </h3>
            <Link
              to={`/traffic?session_id=${encodeURIComponent(alert.session_id)}`}
              className="text-xs text-sky-300 hover:underline"
            >
              Open in Traffic Explorer
            </Link>
          </div>
          {relatedFlows.length === 0 ? (
            <p className="text-xs text-slate-500">
              No matching flow summaries found in storage for this alert.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#26303d] text-slate-400">
                  <tr>
                    <th className="py-2 pr-3 font-medium">Flow</th>
                    <th className="py-2 pr-3 font-medium">Proto</th>
                    <th className="py-2 pr-3 font-medium">Packets</th>
                    <th className="py-2 pr-3 font-medium">Bytes</th>
                    <th className="py-2 font-medium">Reverse Seen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1e2733] font-mono">
                  {relatedFlows.map((f) => (
                    <tr key={f.flow_id}>
                      <td className="py-2 pr-3 text-slate-200">
                        {f.src_ip}:{f.src_port} → {f.dst_ip}:{f.dst_port}
                      </td>
                      <td className="py-2 pr-3 text-slate-300">{f.protocol}</td>
                      <td className="py-2 pr-3 tabular-nums text-slate-200">{f.packets}</td>
                      <td className="py-2 pr-3 tabular-nums text-slate-300">
                        {formatBytes(f.bytes)}
                      </td>
                      <td className="py-2 text-slate-400">
                        {f.reverse_seen ? "yes" : "no"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-5 space-y-3">
          <h3 className="text-sm font-medium text-slate-200">Recommended Steps</h3>
          {alert.recommended_steps.length === 0 ? (
            <p className="text-xs text-slate-500">No specific recommendations attached.</p>
          ) : (
            <ol className="list-decimal pl-5 space-y-2 text-xs text-slate-300">
              {alert.recommended_steps.map((step, idx) => (
                <li key={idx}>{step}</li>
              ))}
            </ol>
          )}
        </div>
      </section>
    </div>
  );
}
