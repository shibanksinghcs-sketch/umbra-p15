import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import {
  fetchAlerts,
  fetchSessions,
  fetchStats,
  pauseSession,
  replaySession,
  resumeSession,
  stopSession,
} from "../api/client";
import {
  ProtocolMixChart,
  SeverityDistributionChart,
} from "../charts/DistributionCharts";
import { ThroughputChart } from "../charts/ThroughputChart";
import { AlertFeed } from "../components/AlertFeed";
import { DataOriginBadge, SessionStatusBadge } from "../components/Badges";
import { EmptyState } from "../components/EmptyState";
import { useReconnectingWebSocket } from "../hooks/useWebSocket";
import type {
  Alert,
  ReplaySpeed,
  SessionRecord,
  StatsResponse,
  WsStatsPayload,
} from "../types/umbra";
import { formatBitrate, formatBytes } from "../utils/format";

export function LiveDashboardPage() {
  const [sessions, setSessions] = useState<SessionRecord[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<string>("");
  const [speed, setSpeed] = useState<ReplaySpeed>("max");
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState<boolean>(false);

  const selectedSession = useMemo(
    () => sessions.find((s) => s.session_id === selectedSessionId) ?? null,
    [sessions, selectedSessionId]
  );

  const loadSnapshot = useCallback(async (targetSid?: string) => {
    try {
      const sessList = await fetchSessions(50, 0);
      setSessions(sessList);
      const effectiveId =
        targetSid && sessList.some((s) => s.session_id === targetSid)
          ? targetSid
          : sessList[0]?.session_id ?? "";
      if (effectiveId !== targetSid) {
        setSelectedSessionId(effectiveId);
      }

      if (effectiveId) {
        const [st, al] = await Promise.all([
          fetchStats(effectiveId),
          fetchAlerts({ session_id: effectiveId, limit: 50 }),
        ]);
        setStats(st);
        setAlerts(al.items);
      } else {
        setStats(null);
        setAlerts([]);
      }
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard data");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSnapshot(selectedSessionId || undefined);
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
        void fetchSessions(50, 0)
          .then(setSessions)
          .catch(() => {});
      }
    },
    [selectedSessionId]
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
      await loadSnapshot(updated.session_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Session control failed");
    } finally {
      setActionBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-lg font-semibold text-slate-100">Live Dashboard</h2>
            {selectedSession ? (
              <DataOriginBadge origin={selectedSession.data_origin} />
            ) : stats?.data_origin ? (
              <DataOriginBadge origin={stats.data_origin} />
            ) : null}
            {selectedSession ? <SessionStatusBadge status={selectedSession.status} /> : null}
          </div>
          <p className="mt-1 text-sm text-slate-400">
            Streaming traffic overview, indicator alerts, and replay controls.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
          <span className="rounded border border-[#26303d] bg-[#11161d] px-2.5 py-1">
            WS Alerts: {alertsWsState}
          </span>
          <span className="rounded border border-[#26303d] bg-[#11161d] px-2.5 py-1">
            WS Stats: {statsWsState}
          </span>
        </div>
      </div>

      {/* Session Selector & Replay Controls */}
      <section className="rounded-lg border border-[#26303d] bg-[#11161d] p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <label className="text-xs text-slate-400" htmlFor="session-select">
            Session
          </label>
          <select
            id="session-select"
            value={selectedSessionId}
            onChange={(e) => setSelectedSessionId(e.target.value)}
            className="rounded border border-[#2b3746] bg-[#0b0f14] px-3 py-1.5 font-mono text-xs text-slate-200"
          >
            {sessions.length === 0 ? (
              <option value="">No sessions available</option>
            ) : (
              sessions.map((s) => (
                <option key={s.session_id} value={s.session_id}>
                  {s.filename} ({s.session_id}) — {s.status} [{s.data_origin}]
                </option>
              ))
            )}
          </select>

          <label className="text-xs text-slate-400" htmlFor="speed-select">
            Replay Speed
          </label>
          <select
            id="speed-select"
            value={speed}
            onChange={(e) => setSpeed(e.target.value as ReplaySpeed)}
            className="rounded border border-[#2b3746] bg-[#0b0f14] px-2.5 py-1.5 font-mono text-xs text-slate-200"
          >
            <option value="1x">1x</option>
            <option value="10x">10x</option>
            <option value="max">max</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={!selectedSession || actionBusy}
            onClick={() => void handleControl("replay")}
            className="rounded border border-[#2f3d4f] bg-[#1b2430] px-3 py-1.5 text-xs font-medium text-slate-100 hover:bg-[#243040] disabled:opacity-40"
          >
            Replay ({speed})
          </button>
          <button
            type="button"
            disabled={selectedSession?.status !== "running" || actionBusy}
            onClick={() => void handleControl("pause")}
            className="rounded border border-[#2b3746] bg-[#151c25] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-[#1c2531] disabled:opacity-40"
          >
            Pause
          </button>
          <button
            type="button"
            disabled={selectedSession?.status !== "paused" || actionBusy}
            onClick={() => void handleControl("resume")}
            className="rounded border border-[#2b3746] bg-[#151c25] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-[#1c2531] disabled:opacity-40"
          >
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
            className="rounded border border-rose-800/70 bg-rose-950/50 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-900/50 disabled:opacity-40"
          >
            Stop
          </button>
        </div>
      </section>

      {error ? (
        <div className="rounded border border-rose-800/70 bg-[#141118] p-4 font-mono text-xs text-rose-300">
          {error}
        </div>
      ) : null}

      {loading && !stats ? (
        <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-8 text-center text-sm text-slate-400">
          Loading telemetry...
        </div>
      ) : !selectedSession ? (
        <EmptyState
          title="No capture or replay session recorded"
          description="Upload a PCAP/PCAPNG file or launch a synthetic sample replay in the Analysis Workspace to observe live telemetry and indicator alerts."
          detail="All metrics and alerts are computed exclusively from passively ingested traffic."
        />
      ) : (
        <>
          {/* Summary KPI Cards */}
          <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-4">
              <div className="text-xs text-slate-400">Packets Processed</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-100">
                {(stats?.packets_processed ?? selectedSession.packets_processed).toLocaleString()}
              </div>
              <div className="mt-1 font-mono text-xs text-slate-500">
                {formatBytes(stats?.bytes_total ?? selectedSession.bytes_total)}
              </div>
            </div>

            <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-4">
              <div className="text-xs text-slate-400">Directional Flows</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-100">
                {(stats?.flows_count ?? selectedSession.flows_count).toLocaleString()}
              </div>
              <div className="mt-1 font-mono text-xs text-slate-500">
                <Link to="/traffic" className="underline underline-offset-2 hover:text-slate-300">
                  Explore flows
                </Link>
              </div>
            </div>

            <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-4">
              <div className="text-xs text-slate-400">Indicator Alerts</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-100">
                {(stats?.alerts_count ?? alerts.length).toLocaleString()}
              </div>
              <div className="mt-1 font-mono text-xs text-slate-500">
                Origin: {selectedSession.data_origin}
              </div>
            </div>

            <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-4">
              <div className="text-xs text-slate-400">Observed Rate</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-100">
                {(stats?.pps ?? 0).toFixed(1)} pps
              </div>
              <div className="mt-1 font-mono text-xs text-slate-500">
                {formatBitrate(stats?.bps ?? 0)}
              </div>
            </div>
          </section>

          {/* Throughput & Distribution Charts */}
          <section className="rounded-lg border border-[#26303d] bg-[#11161d] p-5">
            <h3 className="text-sm font-medium text-slate-200 mb-3">
              Throughput (Packets/s &amp; kbps)
            </h3>
            <ThroughputChart points={stats?.timeseries ?? []} />
          </section>

          <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-5">
              <h3 className="text-sm font-medium text-slate-200 mb-3">Protocol Mix</h3>
              <ProtocolMixChart mix={stats?.protocol_mix ?? {}} />
            </div>
            <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-5">
              <h3 className="text-sm font-medium text-slate-200 mb-3">
                Severity Distribution
              </h3>
              <SeverityDistributionChart distribution={stats?.severity_distribution ?? {}} />
            </div>
          </section>

          {/* Top Talkers + Live Alert Feed */}
          <section className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-5">
              <h3 className="text-sm font-medium text-slate-200 mb-3">Top Talkers</h3>
              {(stats?.top_talkers ?? []).length === 0 ? (
                <p className="text-xs text-slate-500">No flow talkers recorded yet.</p>
              ) : (
                <div className="divide-y divide-[#1e2733] text-xs">
                  {(stats?.top_talkers ?? []).map((t) => (
                    <div key={t.ip} className="py-2 flex items-center justify-between gap-2">
                      <Link
                        to={`/traffic?ip=${encodeURIComponent(t.ip)}`}
                        className="font-mono text-sky-300 hover:underline"
                      >
                        {t.ip}
                      </Link>
                      <span className="font-mono tabular-nums text-slate-400">
                        {t.packets} pkts • {formatBytes(t.bytes)}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="lg:col-span-2 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-medium text-slate-200">
                  Live Alert Feed
                </h3>
                <span className="font-mono text-xs text-slate-500">
                  Click any alert for evidence &amp; visibility notes
                </span>
              </div>
              <AlertFeed alerts={alerts} />
            </div>
          </section>
        </>
      )}
    </div>
  );
}
