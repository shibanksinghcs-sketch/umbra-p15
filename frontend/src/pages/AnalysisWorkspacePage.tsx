import { type FormEvent, useCallback, useEffect, useState } from "react";
import { Link } from "react-router";
import {
  fetchSamples,
  fetchSession,
  fetchSessions,
  getHtmlReportUrl,
  getJsonReportUrl,
  pauseSession,
  resumeSession,
  startSampleSession,
  startUploadSession,
  stopSession,
} from "../api/client";
import { DataOriginBadge, SessionStatusBadge } from "../components/Badges";
import { EmptyState } from "../components/EmptyState";
import type { ReplaySpeed, SampleInfo, SessionRecord } from "../types/umbra";
import { formatBytes, formatIsoTimestamp } from "../utils/format";

export function AnalysisWorkspacePage() {
  const [samples, setSamples] = useState<SampleInfo[]>([]);
  const [sessions, setSessions] = useState<SessionRecord[]>([]);
  const [activeSession, setActiveSession] = useState<SessionRecord | null>(null);

  // Upload form state (data_origin MUST be explicitly selected, never defaulted)
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uploadOrigin, setUploadOrigin] = useState<"" | "REAL_CAPTURE" | "SYNTHETIC">("");
  const [uploadSpeed, setUploadSpeed] = useState<ReplaySpeed>("max");

  // Sample launch state
  const [selectedSample, setSelectedSample] = useState<string>("");
  const [sampleSpeed, setSampleSpeed] = useState<ReplaySpeed>("max");

  const [busy, setBusy] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const refreshLists = useCallback(async () => {
    try {
      const [smp, ses] = await Promise.all([fetchSamples(), fetchSessions(20, 0)]);
      setSamples(smp);
      setSessions(ses);
      setSelectedSample((prev) => prev || smp[0]?.name || "");
      setActiveSession((prev) => {
        if (prev) {
          return ses.find((s) => s.session_id === prev.session_id) ?? prev;
        }
        return ses[0] ?? null;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load workspace metadata");
    }
  }, []);

  useEffect(() => {
    void refreshLists();
  }, [refreshLists]);

  // Poll active session progress while running/paused
  useEffect(() => {
    if (!activeSession) return;
    if (activeSession.status !== "running" && activeSession.status !== "paused") return;

    const timer = window.setInterval(() => {
      void fetchSession(activeSession.session_id)
        .then((updated) => {
          setActiveSession(updated);
          if (updated.status !== "running" && updated.status !== "paused") {
            void refreshLists();
          }
        })
        .catch(() => {});
    }, 500);

    return () => window.clearInterval(timer);
  }, [activeSession, refreshLists]);

  const handleUploadSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedFile) {
      setError("Please select a .pcap or .pcapng file to upload.");
      return;
    }
    if (uploadOrigin !== "REAL_CAPTURE" && uploadOrigin !== "SYNTHETIC") {
      setError("You must explicitly select the capture data origin (REAL_CAPTURE or SYNTHETIC).");
      return;
    }

    setBusy(true);
    setError(null);
    try {
      const created = await startUploadSession({
        file: selectedFile,
        dataOrigin: uploadOrigin,
        speed: uploadSpeed,
      });
      setActiveSession(created);
      await refreshLists();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed");
    } finally {
      setBusy(false);
    }
  };

  const handleSampleStart = async () => {
    if (!selectedSample) return;
    const sampleMeta = samples.find((s) => s.name === selectedSample);
    setBusy(true);
    setError(null);
    try {
      const created = await startSampleSession({
        sampleName: selectedSample,
        speed: sampleSpeed,
        dataOrigin: sampleMeta?.data_origin,
      });
      setActiveSession(created);
      await refreshLists();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start sample session");
    } finally {
      setBusy(false);
    }
  };

  const handleControl = async (action: "pause" | "resume" | "stop") => {
    if (!activeSession) return;
    setBusy(true);
    try {
      const updated =
        action === "pause"
          ? await pauseSession(activeSession.session_id)
          : action === "resume"
            ? await resumeSession(activeSession.session_id)
            : await stopSession(activeSession.session_id);
      setActiveSession(updated);
      await refreshLists();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Control action failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">Analysis Workspace</h2>
        <p className="mt-1 text-sm text-slate-400">
          Upload PCAP/PCAPNG captures with explicit origin labelling, replay local samples, and download session JSON reports.
        </p>
      </div>

      {error ? (
        <div className="rounded border border-rose-800/70 bg-[#141118] p-4 font-mono text-xs text-rose-300">
          {error}
        </div>
      ) : null}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Upload Capture Form */}
        <form
          onSubmit={(e) => void handleUploadSubmit(e)}
          className="rounded-lg border border-[#26303d] bg-[#11161d] p-5 space-y-4"
        >
          <h3 className="text-sm font-medium text-slate-200">Upload PCAP / PCAPNG</h3>
          <div>
            <label className="block text-xs text-slate-400 mb-1.5" htmlFor="pcap-file">
              Capture File (.pcap or .pcapng)
            </label>
            <input
              id="pcap-file"
              type="file"
              accept=".pcap,.pcapng"
              onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
              className="block w-full text-xs text-slate-300 file:mr-3 file:rounded file:border file:border-[#2f3d4f] file:bg-[#1b2430] file:px-3 file:py-1.5 file:text-xs file:text-slate-200"
            />
          </div>

          <fieldset className="space-y-1.5">
            <legend className="text-xs text-slate-400">
              Data Origin <span className="text-rose-400">* (Required)</span>
            </legend>
            <div className="flex flex-wrap gap-4 pt-1 text-xs">
              <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
                <input
                  type="radio"
                  name="data_origin"
                  value="REAL_CAPTURE"
                  checked={uploadOrigin === "REAL_CAPTURE"}
                  onChange={() => setUploadOrigin("REAL_CAPTURE")}
                />
                <span>REAL_CAPTURE (real network tap/mirror)</span>
              </label>
              <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
                <input
                  type="radio"
                  name="data_origin"
                  value="SYNTHETIC"
                  checked={uploadOrigin === "SYNTHETIC"}
                  onChange={() => setUploadOrigin("SYNTHETIC")}
                />
                <span>SYNTHETIC (generated test PCAP)</span>
              </label>
            </div>
          </fieldset>

          <div>
            <label className="block text-xs text-slate-400 mb-1.5" htmlFor="upload-speed">
              Replay Speed
            </label>
            <select
              id="upload-speed"
              value={uploadSpeed}
              onChange={(e) => setUploadSpeed(e.target.value as ReplaySpeed)}
              className="rounded border border-[#2b3746] bg-[#0b0f14] px-3 py-1.5 font-mono text-xs text-slate-200"
            >
              <option value="1x">1x (capture clock)</option>
              <option value="10x">10x</option>
              <option value="max">max (unthrottled)</option>
            </select>
          </div>

          <button
            type="submit"
            disabled={busy || !selectedFile || !uploadOrigin}
            className="rounded border border-[#2f3d4f] bg-[#1b2430] px-4 py-2 text-xs font-medium text-slate-100 hover:bg-[#253243] disabled:opacity-40"
          >
            Upload &amp; Start Replay
          </button>
        </form>

        {/* Sample Capture Selector */}
        <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-5 space-y-4">
          <h3 className="text-sm font-medium text-slate-200">
            Sample Captures (data/samples)
          </h3>

          {samples.length === 0 ? (
            <EmptyState
              title="No sample captures in data/samples"
              description="Generate synthetic captures via scripts/gen_traffic.py or place sample .pcap/.pcapng files in data/samples."
            />
          ) : (
            <>
              <div>
                <label className="block text-xs text-slate-400 mb-1.5" htmlFor="sample-select">
                  Select Sample
                </label>
                <select
                  id="sample-select"
                  value={selectedSample}
                  onChange={(e) => setSelectedSample(e.target.value)}
                  className="w-full rounded border border-[#2b3746] bg-[#0b0f14] px-3 py-1.5 font-mono text-xs text-slate-200"
                >
                  {samples.map((s) => (
                    <option key={s.name} value={s.name}>
                      {s.name} ({formatBytes(s.size_bytes)}) [{s.data_origin}]
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1.5" htmlFor="sample-speed">
                  Replay Speed
                </label>
                <select
                  id="sample-speed"
                  value={sampleSpeed}
                  onChange={(e) => setSampleSpeed(e.target.value as ReplaySpeed)}
                  className="rounded border border-[#2b3746] bg-[#0b0f14] px-3 py-1.5 font-mono text-xs text-slate-200"
                >
                  <option value="1x">1x</option>
                  <option value="10x">10x</option>
                  <option value="max">max</option>
                </select>
              </div>

              <button
                type="button"
                disabled={busy || !selectedSample}
                onClick={() => void handleSampleStart()}
                className="rounded border border-[#2f3d4f] bg-[#1b2430] px-4 py-2 text-xs font-medium text-slate-100 hover:bg-[#253243] disabled:opacity-40"
              >
                Start Sample Replay
              </button>
            </>
          )}
        </div>
      </div>

      {/* Session Processing Summary & Report Download */}
      <section className="rounded-lg border border-[#26303d] bg-[#11161d] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-sm font-medium text-slate-200">
            Session Progress &amp; Processing Summary
          </h3>
          {sessions.length > 0 ? (
            <select
              aria-label="Inspect session"
              value={activeSession?.session_id ?? ""}
              onChange={(e) => {
                const found = sessions.find((s) => s.session_id === e.target.value) ?? null;
                setActiveSession(found);
              }}
              className="rounded border border-[#2b3746] bg-[#0b0f14] px-2.5 py-1 font-mono text-xs text-slate-200"
            >
              {sessions.map((s) => (
                <option key={s.session_id} value={s.session_id}>
                  {s.filename} ({s.session_id})
                </option>
              ))}
            </select>
          ) : null}
        </div>

        {!activeSession ? (
          <p className="text-xs text-slate-500">
            No sessions have been run yet.
          </p>
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2.5">
                <SessionStatusBadge status={activeSession.status} />
                <DataOriginBadge origin={activeSession.data_origin} />
                <span className="font-mono text-xs text-slate-200">
                  {activeSession.filename}
                </span>
                <span className="font-mono text-xs text-slate-500">
                  speed={activeSession.speed} • started {formatIsoTimestamp(activeSession.started_at)}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {activeSession.status === "running" ? (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleControl("pause")}
                    className="rounded border border-[#2b3746] bg-[#151c25] px-3 py-1.5 text-xs text-slate-200"
                  >
                    Pause
                  </button>
                ) : null}
                {activeSession.status === "paused" ? (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleControl("resume")}
                    className="rounded border border-[#2b3746] bg-[#151c25] px-3 py-1.5 text-xs text-slate-200"
                  >
                    Resume
                  </button>
                ) : null}
                {activeSession.status === "running" || activeSession.status === "paused" ? (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleControl("stop")}
                    className="rounded border border-rose-800/70 bg-rose-950/50 px-3 py-1.5 text-xs text-rose-200"
                  >
                    Stop
                  </button>
                ) : null}

                <a
                  href={getHtmlReportUrl(activeSession.session_id)}
                  download={`${activeSession.session_id}.html`}
                  className="rounded border border-sky-700/70 bg-sky-950/60 px-3 py-1.5 text-xs font-medium text-sky-100 hover:bg-sky-900/70"
                >
                  Download report
                </a>
                <a
                  href={getJsonReportUrl(activeSession.session_id)}
                  download={`${activeSession.session_id}.json`}
                  className="rounded border border-[#2f3d4f] bg-[#1b2430] px-3 py-1.5 text-xs font-medium text-slate-100 hover:bg-[#253243]"
                >
                  JSON Report
                </a>
                <Link
                  to="/"
                  className="rounded border border-[#2b3746] bg-[#151c25] px-3 py-1.5 text-xs text-slate-200 hover:bg-[#1b2430]"
                >
                  View Dashboard
                </Link>
              </div>
            </div>

            {activeSession.error ? (
              <p className="font-mono text-xs text-rose-400">
                Error: {activeSession.error}
              </p>
            ) : null}

            <dl className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-4 border-t border-[#1e2733] pt-4 text-xs font-mono">
              <div>
                <dt className="text-slate-400">Parsed</dt>
                <dd className="mt-1 text-slate-100 tabular-nums">
                  {activeSession.packets_parsed}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Processed</dt>
                <dd className="mt-1 text-slate-100 tabular-nums">
                  {activeSession.packets_processed}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Skipped / Malformed</dt>
                <dd className="mt-1 text-slate-300 tabular-nums">
                  {activeSession.packets_skipped} / {activeSession.packets_malformed}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Bytes</dt>
                <dd className="mt-1 text-slate-100 tabular-nums">
                  {formatBytes(activeSession.bytes_total)}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Flows</dt>
                <dd className="mt-1 text-slate-100 tabular-nums">
                  {activeSession.flows_count}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Alerts</dt>
                <dd className="mt-1 text-slate-100 tabular-nums">
                  {activeSession.alerts_count}
                </dd>
              </div>
            </dl>
          </div>
        )}
      </section>
    </div>
  );
}
