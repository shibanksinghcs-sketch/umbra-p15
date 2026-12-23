import {
  Pause,
  Play,
  RotateCcw,
  ShieldAlert,
  Square,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router";
import {
  fetchAlerts,
  fetchStats,
  pauseSession,
  replaySession,
  resumeSession,
  stopSession,
} from "../api/client";
import { DetectionTimelineChart } from "../charts/DetectionTimelineChart";
import {
  ProtocolMixChart,
  SeverityDistributionChart,
} from "../charts/DistributionCharts";
import { Sparkline } from "../charts/Sparkline";
import { ThroughputChart } from "../charts/ThroughputChart";
import { AlertFeed } from "../components/AlertFeed";
import { EmptyState } from "../components/EmptyState";
import { SkeletonCardGrid, SkeletonPanel } from "../components/Skeleton";
import { useToast } from "../components/Toast";
import { useSessionContext } from "../context/SessionContext";
import { useReconnectingWebSocket } from "../hooks/useWebSocket";
import { TOKENS } from "../theme/tokens";
import type { Alert, SessionRecord, StatsResponse, WsStatsPayload } from "../types/umbra";
import { formatBitrate, formatBytes } from "../utils/format";

export function LiveDashboardPage() {
  const {
    selectedSessionId,
    selectedSession,
    speed,
    setSelectedSessionId,
    refreshSessions,
    updateSessionInList,
  } = useSessionContext();
  const { pushToast } = useToast();

  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState<boolean>(false);
  const [recentIds, setRecentIds] = useState<Set<string>>(new Set());
  const timersRef = useRef<number[]>([]);

  useEffect(() => {
    const timers = timersRef.current;
    return () => {
      for (const id of timers) window.clearTimeout(id);
    };
  }, []);

  const loadSnapshot = useCallback(
    async (targetSid?: string) => {
      const effectiveId = targetSid ?? selectedSessionId;
      if (!effectiveId) {
        setStats(null);
        setAlerts([]);
        setLoading(false);
        return;
      }
      try {
        const [st, al] = await Promise.all([
          fetchStats(effectiveId),
          fetchAlerts({ session_id: effectiveId, limit: 100 }),
        ]);
        setStats(st);
        setAlerts(al.items);
        setError(null);
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Failed to load dashboard data";
        setError(msg);
        pushToast(msg, "error");
      } finally {
        setLoading(false);
      }
    },
    [selectedSessionId, pushToast]
  );

  useEffect(() => {
    void loadSnapshot(selectedSessionId);
  }, [loadSnapshot, selectedSessionId]);

  const handleWsAlert = useCallback(
    (incoming: Alert) => {
      if (selectedSessionId && incoming.session_id !== selectedSessionId) {
        return;
      }
      setAlerts((prev) => {
        const existingIdx = prev.findIndex((a) => a.alert_id === incoming.alert_id);
        if (existingIdx >= 0) {
          const copy = [...prev];
          copy[existingIdx] = incoming;
          return copy;
        }
        return [incoming, ...prev].slice(0, 100);
      });
      setRecentIds((prev) => {
        const next = new Set(prev);
        next.add(incoming.alert_id);
        return next;
      });
      const timeoutId = window.setTimeout(() => {
        setRecentIds((prev) => {
          const next = new Set(prev);
          next.delete(incoming.alert_id);
          return next;
        });
      }, 2000);
      timersRef.current.push(timeoutId);
    },
    [selectedSessionId]
  );

  const handleWsStats = useCallback(
    (payload: WsStatsPayload) => {
      if (
        payload.stats.session_id &&
        (!selectedSessionId || payload.stats.session_id === selectedSessionId)
      ) {
        setStats(payload.stats);
        if (!selectedSessionId) {
          setSelectedSessionId(payload.stats.session_id);
        }
        void refreshSessions();
      }
    },
    [selectedSessionId, setSelectedSessionId, refreshSessions]
  );

  const alertsWsState = useReconnectingWebSocket<Alert>("/ws/alerts", handleWsAlert);
  const statsWsState = useReconnectingWebSocket<WsStatsPayload>("/ws/stats", handleWsStats);

  const handleControl = async (action: "pause" | "resume" | "stop" | "replay") => {
    if (!selectedSessionId) return;
    setActionBusy(true);
    setError(null);
    try {
      let updated: SessionRecord;
      if (action === "pause") {
        updated = await pauseSession(selectedSessionId);
      } else if (action === "resume") {
        updated = await resumeSession(selectedSessionId);
      } else if (action === "stop") {
        updated = await stopSession(selectedSessionId);
      } else {
        updated = await replaySession(selectedSessionId, speed);
        setSelectedSessionId(updated.session_id);
      }
      updateSessionInList(updated);
      await refreshSessions();
      await loadSnapshot(updated.session_id);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Session control failed";
      setError(msg);
      pushToast(msg, "error");
    } finally {
      setActionBusy(false);
    }
  };

  // Real sparkline series derived solely from stats.timeseries and real alerts
  const ppsSpark = useMemo(() => (stats?.timeseries ?? []).map((p) => p.pps), [stats]);
  const bpsSpark = useMemo(() => (stats?.timeseries ?? []).map((p) => p.bps / 1000), [stats]);
  const cumulativePktsSpark = useMemo(() => {
    let sum = 0;
    return (stats?.timeseries ?? []).map((p) => {
      sum += p.packets;
      return sum;
    });
  }, [stats]);

  const activeThreatClasses = useMemo(() => {
    const dist = stats?.threat_class_distribution ?? {};
    const fromStats = Object.keys(dist).filter((k) => dist[k] > 0);
    if (fromStats.length > 0) return fromStats;
    return Array.from(new Set(alerts.map((a) => a.threat_class)));
  }, [stats, alerts]);

  const alertTrendSpark = useMemo(() => {
    if (alerts.length < 2) return [];
    const buckets = new Map<number, number>();
    for (const a of alerts) {
      const t = a.first_evidence_ts ?? Date.parse(a.timestamp) / 1000;
      const b = Math.floor(t / 10) * 10;
      buckets.set(b, (buckets.get(b) ?? 0) + 1);
    }
    return Array.from(buckets.entries())
      .sort((a, b) => a[0] - b[0])
      .map(([, count]) => count);
  }, [alerts]);

  const maxTalkerBytes = useMemo(() => {
    const list = stats?.top_talkers ?? [];
    return list.reduce((max, t) => Math.max(max, t.bytes), 1);
  }, [stats]);

  return (
    <div className="space-y-5">
      {/* Header & Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#eef2f7]">
            Live Dashboard
          </h1>
          <p className="mt-0.5 text-xs text-[#a8b5c6]">
            Streaming unidirectional telemetry, indicator timeline, and live alert feed.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="hidden sm:flex items-center gap-1.5 font-mono text-[10px] text-[#7c8ba1] mr-1">
            <span className="rounded border border-[#1f2836] bg-[#10151d] px-2 py-1">
              WS alerts: {alertsWsState}
            </span>
            <span className="rounded border border-[#1f2836] bg-[#10151d] px-2 py-1">
              WS stats: {statsWsState}
            </span>
          </div>

          <button
            type="button"
            disabled={!selectedSession || actionBusy}
            onClick={() => void handleControl("replay")}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#283446] bg-[#161d27] px-2.5 py-1.5 text-xs font-medium text-[#eef2f7] hover:bg-[#1d2633] disabled:opacity-40"
          >
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            Replay ({speed})
          </button>
          <button
            type="button"
            disabled={selectedSession?.status !== "running" || actionBusy}
            onClick={() => void handleControl("pause")}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#283446] bg-[#161d27] px-2.5 py-1.5 text-xs font-medium text-[#eef2f7] hover:bg-[#1d2633] disabled:opacity-40"
          >
            <Pause className="h-3.5 w-3.5" aria-hidden="true" />
            Pause
          </button>
          <button
            type="button"
            disabled={selectedSession?.status !== "paused" || actionBusy}
            onClick={() => void handleControl("resume")}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#283446] bg-[#161d27] px-2.5 py-1.5 text-xs font-medium text-[#eef2f7] hover:bg-[#1d2633] disabled:opacity-40"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            Resume
          </button>
          <button
            type="button"
            disabled={
              !selectedSession ||
              (selectedSession.status !== "running" && selectedSession.status !== "paused") ||
              actionBusy
            }
            onClick={() => void handleControl("stop")}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#7f1d1d] bg-[#2b1114] px-2.5 py-1.5 text-xs font-medium text-[#fecaca] hover:bg-[#3b151a] disabled:opacity-40"
          >
            <Square className="h-3 w-3" aria-hidden="true" />
            Stop
          </button>
        </div>
      </div>

      {error ? (
        <div className="rounded-md border border-[#b91c1c] bg-[#211013] p-3.5 font-mono text-xs text-[#fecaca]">
          {error}
        </div>
      ) : null}

      {loading && !stats ? (
        <div className="space-y-4">
          <SkeletonCardGrid count={4} />
          <SkeletonPanel heightClass="h-64" />
        </div>
      ) : !selectedSession ? (
        <EmptyState
          icon={<ShieldAlert className="h-5 w-5" aria-hidden="true" />}
          title="No capture or replay session recorded"
          description="Start a replay in the Analysis Workspace to stream packets through UMBRA's passive pipeline and inspect live telemetry and indicator alerts."
          detail="Every alert comes exclusively from processed traffic — zero hardcoded or demo-mode alerts."
          actionLabel="Start a replay"
          actionTo="/analysis"
        />
      ) : (
        <>
          {/* KPI Row with real sparklines */}
          <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
            <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-4 flex flex-col gap-2">
              <div className="flex items-center justify-between text-xs text-[#a8b5c6]">
                <span>Packets Processed</span>
                <span className="font-mono text-[11px] text-[#7c8ba1]">
                  {formatBytes(stats?.bytes_total ?? selectedSession.bytes_total)}
                </span>
              </div>
              <div className="font-mono text-2xl font-semibold tabular-nums text-[#eef2f7]">
                {(stats?.packets_processed ?? selectedSession.packets_processed).toLocaleString()}
              </div>
              <Sparkline values={cumulativePktsSpark} color={TOKENS.accent.base} />
            </div>

            <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-4 flex flex-col gap-2">
              <div className="flex items-center justify-between text-xs text-[#a8b5c6]">
                <span>Directional Flows</span>
                <Link
                  to="/traffic"
                  className="font-mono text-[11px] text-[#60a5fa] hover:underline"
                >
                  Explore
                </Link>
              </div>
              <div className="font-mono text-2xl font-semibold tabular-nums text-[#eef2f7]">
                {(stats?.flows_count ?? selectedSession.flows_count).toLocaleString()}
              </div>
              <Sparkline values={bpsSpark} color={TOKENS.chart.secondarySeries} />
            </div>

            <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-4 flex flex-col gap-2">
              <div className="flex items-center justify-between text-xs text-[#a8b5c6]">
                <span>Indicator Alerts</span>
                <span className="font-mono text-[11px] text-[#7c8ba1]">
                  {(stats?.pps ?? 0).toFixed(1)} pps
                </span>
              </div>
              <div className="font-mono text-2xl font-semibold tabular-nums text-[#eef2f7]">
                {(stats?.alerts_count ?? alerts.length).toLocaleString()}
              </div>
              <Sparkline
                values={alertTrendSpark.length >= 2 ? alertTrendSpark : ppsSpark}
                color="#d97706"
              />
            </div>

            <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-4 flex flex-col gap-2">
              <div className="flex items-center justify-between text-xs text-[#a8b5c6]">
                <span>Active Threat Classes</span>
                <span className="font-mono text-[11px] text-[#7c8ba1]">
                  {formatBitrate(stats?.bps ?? 0)}
                </span>
              </div>
              <div className="font-mono text-2xl font-semibold tabular-nums text-[#eef2f7]">
                {activeThreatClasses.length}
                <span className="text-sm font-normal text-[#7c8ba1]"> / 6</span>
              </div>
              <div className="flex flex-wrap gap-1 min-h-7 items-center">
                {activeThreatClasses.length === 0 ? (
                  <span className="font-mono text-[11px] text-[#7c8ba1]">None triggered</span>
                ) : (
                  activeThreatClasses.map((cls) => (
                    <span
                      key={cls}
                      className="rounded border border-[#283446] bg-[#161d27] px-1.5 py-0.5 font-mono text-[10px] text-[#a8b5c6]"
                    >
                      {cls}
                    </span>
                  ))
                )}
              </div>
            </div>
          </section>

          {/* Throughput Area Chart */}
          <section className="rounded-lg border border-[#1f2836] bg-[#10151d] p-5">
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-sm font-medium text-[#eef2f7]">
                Throughput (pps &amp; kbps)
              </h2>
              <span className="font-mono text-[11px] text-[#7c8ba1]">
                {stats?.timeseries.length ?? 0} 1s buckets
              </span>
            </div>
            <ThroughputChart points={stats?.timeseries ?? []} />
          </section>

          {/* Detection Timeline + Distributions */}
          <section className="grid grid-cols-1 xl:grid-cols-3 gap-4">
            <div className="xl:col-span-1 rounded-lg border border-[#1f2836] bg-[#10151d] p-5">
              <h2 className="text-sm font-medium text-[#eef2f7] mb-3">
                Detection Timeline (by Class)
              </h2>
              <DetectionTimelineChart alerts={alerts} />
            </div>
            <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-5">
              <h2 className="text-sm font-medium text-[#eef2f7] mb-3">
                Severity Distribution
              </h2>
              <SeverityDistributionChart distribution={stats?.severity_distribution ?? {}} />
            </div>
            <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-5">
              <h2 className="text-sm font-medium text-[#eef2f7] mb-3">Protocol Mix</h2>
              <ProtocolMixChart mix={stats?.protocol_mix ?? {}} />
            </div>
          </section>

          {/* Top Talkers + Live Alert Feed */}
          <section className="grid grid-cols-1 xl:grid-cols-3 gap-4">
            <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-5">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-sm font-medium text-[#eef2f7]">Top Talkers</h2>
                <span className="font-mono text-[10px] uppercase tracking-wide text-[#7c8ba1]">
                  Source Bytes
                </span>
              </div>
              {(stats?.top_talkers ?? []).length === 0 ? (
                <p className="text-xs text-[#7c8ba1]">No flow talkers recorded yet.</p>
              ) : (
                <table className="w-full text-xs">
                  <thead className="border-b border-[#1f2836] text-[#7c8ba1]">
                    <tr>
                      <th className="py-1.5 text-left font-medium">IP</th>
                      <th className="py-1.5 text-right font-medium">Pkts</th>
                      <th className="py-1.5 text-right font-medium">Bytes</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1f2836] font-mono">
                    {(stats?.top_talkers ?? []).map((t) => {
                      const widthPct = Math.max(3, Math.round((t.bytes / maxTalkerBytes) * 100));
                      return (
                        <tr key={t.ip}>
                          <td className="py-2 pr-2">
                            <Link
                              to={`/traffic?ip=${encodeURIComponent(t.ip)}`}
                              className="text-[#60a5fa] hover:underline"
                            >
                              {t.ip}
                            </Link>
                            <div className="mt-1 h-1 w-full rounded-sm bg-[#161d27] overflow-hidden">
                              <div
                                className="h-full bg-[#3b82f6]"
                                style={{ width: `${widthPct}%` }}
                              />
                            </div>
                          </td>
                          <td className="py-2 text-right tabular-nums text-[#a8b5c6] align-top">
                            {t.packets.toLocaleString()}
                          </td>
                          <td className="py-2 text-right tabular-nums text-[#eef2f7] align-top">
                            {formatBytes(t.bytes)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>

            <div className="xl:col-span-2 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-medium text-[#eef2f7]">
                  Live Alert Feed ({alerts.length})
                </h2>
                <span className="font-mono text-[11px] text-[#7c8ba1]">
                  Newest first • Click any row for evidence &amp; visibility notes
                </span>
              </div>
              <AlertFeed alerts={alerts} recentIds={recentIds} />
            </div>
          </section>
        </>
      )}
    </div>
  );
}
