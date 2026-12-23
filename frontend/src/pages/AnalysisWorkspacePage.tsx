import { Download, FileJson, Play, Upload } from "lucide-react";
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
import { useToast } from "../components/Toast";
import { useSessionContext } from "../context/SessionContext";
import type { ReplaySpeed, SampleInfo, SessionRecord } from "../types/umbra";
import { formatBytes, formatIsoTimestamp } from "../utils/format";

export function AnalysisWorkspacePage() {
  const { setSelectedSessionId, refreshSessions, updateSessionInList } = useSessionContext();
  const { pushToast } = useToast();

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
      const msg = err instanceof Error ? err.message : "Failed to load workspace metadata";
      setError(msg);
    }
  }, []);

  useEffect(() => {
    void refreshLists();
  }, [refreshLists]);

  useEffect(() => {
    if (!activeSession) return;
    if (activeSession.status !== "running" && activeSession.status !== "paused") return;

    const timer = window.setInterval(() => {
      void fetchSession(activeSession.session_id)
        .then((updated) => {
          setActiveSession(updated);
          updateSessionInList(updated);
          if (updated.status !== "running" && updated.status !== "paused") {
            void refreshLists();
            void refreshSessions();
          }
        })
        .catch(() => {});
    }, 500);

    return () => window.clearInterval(timer);
  }, [activeSession, refreshLists, refreshSessions, updateSessionInList]);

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
      updateSessionInList(created);
      setSelectedSessionId(created.session_id);
      pushToast(`Started upload replay: ${created.filename}`, "success");
      await refreshLists();
      await refreshSessions();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Upload failed";
      setError(msg);
      pushToast(msg, "error");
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
      updateSessionInList(created);
      setSelectedSessionId(created.session_id);
      pushToast(`Started sample replay: ${created.filename}`, "success");
      await refreshLists();
      await refreshSessions();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to start sample session";
      setError(msg);
      pushToast(msg, "error");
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
      updateSessionInList(updated);
      await refreshLists();
      await refreshSessions();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Control action failed";
      setError(msg);
      pushToast(msg, "error");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-[#eef2f7]">
          Analysis Workspace
        </h1>
        <p className="mt-0.5 text-xs text-[#a8b5c6]">
          Upload PCAP/PCAPNG captures with explicit origin labelling, replay local samples, and download printable HTML or JSON reports.
        </p>
      </div>

      {error ? (
        <div className="rounded-md border border-[#b91c1c] bg-[#211013] p-3.5 font-mono text-xs text-[#fecaca]">
          {error}
        </div>
      ) : null}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Upload Capture Form */}
        <form
          onSubmit={(e) => void handleUploadSubmit(e)}
          className="rounded-lg border border-[#1f2836] bg-[#10151d] p-5 space-y-4"
        >
          <div className="flex items-center gap-2">
            <Upload className="h-4 w-4 text-[#60a5fa]" aria-hidden="true" />
            <h2 className="text-sm font-medium text-[#eef2f7]">Upload PCAP / PCAPNG</h2>
          </div>

          <div>
            <label className="block text-xs text-[#a8b5c6] mb-1.5" htmlFor="pcap-file">
              Capture File (.pcap or .pcapng)
            </label>
            <input
              id="pcap-file"
              type="file"
              accept=".pcap,.pcapng"
              onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
              className="block w-full text-xs text-[#a8b5c6] file:mr-3 file:rounded-md file:border file:border-[#283446] file:bg-[#161d27] file:px-3 file:py-1.5 file:text-xs file:text-[#eef2f7] hover:file:bg-[#1d2633]"
            />
          </div>

          <fieldset className="space-y-1.5">
            <legend className="text-xs text-[#a8b5c6]">
              Data Origin <span className="text-[#f87171]">* (Required)</span>
            </legend>
            <div className="flex flex-wrap gap-3 pt-1 text-xs">
              <label className="flex items-center gap-2 rounded-md border border-[#283446] bg-[#161d27] px-3 py-2 text-[#eef2f7] cursor-pointer">
                <input
                  type="radio"
                  name="data_origin"
                  value="REAL_CAPTURE"
                  checked={uploadOrigin === "REAL_CAPTURE"}
                  onChange={() => setUploadOrigin("REAL_CAPTURE")}
                />
                <span>REAL_CAPTURE</span>
              </label>
              <label className="flex items-center gap-2 rounded-md border border-[#283446] bg-[#161d27] px-3 py-2 text-[#eef2f7] cursor-pointer">
                <input
                  type="radio"
                  name="data_origin"
                  value="SYNTHETIC"
                  checked={uploadOrigin === "SYNTHETIC"}
                  onChange={() => setUploadOrigin("SYNTHETIC")}
                />
                <span>SYNTHETIC</span>
              </label>
            </div>
          </fieldset>

          <div>
            <label className="block text-xs text-[#a8b5c6] mb-1.5" htmlFor="upload-speed">
              Replay Speed
            </label>
            <select
              id="upload-speed"
              value={uploadSpeed}
              onChange={(e) => setUploadSpeed(e.target.value as ReplaySpeed)}
              className="rounded-md border border-[#283446] bg-[#161d27] px-3 py-1.5 font-mono text-xs text-[#eef2f7]"
            >
              <option value="1x">1x (capture clock)</option>
              <option value="10x">10x</option>
              <option value="max">max (unthrottled)</option>
            </select>
          </div>

          <button
            type="submit"
            disabled={busy || !selectedFile || !uploadOrigin}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#3b82f6] bg-[#17253a] px-4 py-2 text-xs font-medium text-[#eef2f7] hover:bg-[#1e314d] disabled:opacity-40"
          >
            <Upload className="h-3.5 w-3.5" aria-hidden="true" />
            Upload &amp; Start Replay
          </button>
        </form>

        {/* Sample Capture Selector */}
        <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Play className="h-4 w-4 text-[#60a5fa]" aria-hidden="true" />
            <h2 className="text-sm font-medium text-[#eef2f7]">
              Sample Captures (data/samples)
            </h2>
          </div>

          {samples.length === 0 ? (
            <EmptyState
              title="No sample captures in data/samples"
              description="Generate synthetic captures via scripts/gen_traffic.py or place sample .pcap/.pcapng files in data/samples."
            />
          ) : (
            <>
              <div>
                <label className="block text-xs text-[#a8b5c6] mb-1.5" htmlFor="sample-select">
                  Select Sample
                </label>
                <select
                  id="sample-select"
                  value={selectedSample}
                  onChange={(e) => setSelectedSample(e.target.value)}
                  className="w-full rounded-md border border-[#283446] bg-[#161d27] px-3 py-1.5 font-mono text-xs text-[#eef2f7]"
                >
                  {samples.map((s) => (
                    <option key={s.name} value={s.name}>
                      {s.name} ({formatBytes(s.size_bytes)}) [{s.data_origin}]
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs text-[#a8b5c6] mb-1.5" htmlFor="sample-speed">
                  Replay Speed
                </label>
                <select
                  id="sample-speed"
                  value={sampleSpeed}
                  onChange={(e) => setSampleSpeed(e.target.value as ReplaySpeed)}
                  className="rounded-md border border-[#283446] bg-[#161d27] px-3 py-1.5 font-mono text-xs text-[#eef2f7]"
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
                className="inline-flex items-center gap-1.5 rounded-md border border-[#3b82f6] bg-[#17253a] px-4 py-2 text-xs font-medium text-[#eef2f7] hover:bg-[#1e314d] disabled:opacity-40"
              >
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                Start Sample Replay
              </button>
            </>
          )}
        </div>
      </div>

      {/* Session Processing Summary & Report Download */}
      <section className="rounded-lg border border-[#1f2836] bg-[#10151d] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-medium text-[#eef2f7]">
            Session Progress &amp; Processing Summary
          </h2>
          {sessions.length > 0 ? (
            <select
              aria-label="Inspect session"
              value={activeSession?.session_id ?? ""}
              onChange={(e) => {
                const found = sessions.find((s) => s.session_id === e.target.value) ?? null;
                setActiveSession(found);
              }}
              className="rounded-md border border-[#283446] bg-[#161d27] px-2.5 py-1 font-mono text-xs text-[#eef2f7]"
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
          <p className="text-xs text-[#7c8ba1]">
            No sessions have been run yet. Upload a capture or start a sample replay above.
          </p>
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <SessionStatusBadge status={activeSession.status} />
                <DataOriginBadge origin={activeSession.data_origin} />
                <span className="font-mono text-xs text-[#eef2f7]">{activeSession.filename}</span>
                <span className="font-mono text-xs text-[#7c8ba1]">
                  speed={activeSession.speed} • started{" "}
                  {formatIsoTimestamp(activeSession.started_at)}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {activeSession.status === "running" ? (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleControl("pause")}
                    className="rounded-md border border-[#283446] bg-[#161d27] px-3 py-1.5 text-xs text-[#eef2f7]"
                  >
                    Pause
                  </button>
                ) : null}
                {activeSession.status === "paused" ? (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleControl("resume")}
                    className="rounded-md border border-[#283446] bg-[#161d27] px-3 py-1.5 text-xs text-[#eef2f7]"
                  >
                    Resume
                  </button>
                ) : null}
                {activeSession.status === "running" || activeSession.status === "paused" ? (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleControl("stop")}
                    className="rounded-md border border-[#7f1d1d] bg-[#2b1114] px-3 py-1.5 text-xs text-[#fecaca]"
                  >
                    Stop
                  </button>
                ) : null}

                <a
                  href={getHtmlReportUrl(activeSession.session_id)}
                  download={`${activeSession.session_id}.html`}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#3b82f6] bg-[#17253a] px-3 py-1.5 text-xs font-medium text-[#eef2f7] hover:bg-[#1e314d]"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  Download report
                </a>
                <a
                  href={getJsonReportUrl(activeSession.session_id)}
                  download={`${activeSession.session_id}.json`}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#283446] bg-[#161d27] px-3 py-1.5 text-xs font-medium text-[#eef2f7] hover:bg-[#1d2633]"
                >
                  <FileJson className="h-3.5 w-3.5" aria-hidden="true" />
                  JSON
                </a>
                <Link
                  to="/"
                  className="rounded-md border border-[#283446] bg-[#161d27] px-3 py-1.5 text-xs text-[#a8b5c6] hover:text-[#eef2f7] hover:bg-[#1d2633]"
                >
                  View Dashboard
                </Link>
              </div>
            </div>

            {activeSession.error ? (
              <p className="font-mono text-xs text-[#f87171]">Error: {activeSession.error}</p>
            ) : null}

            <dl className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 border-t border-[#1f2836] pt-4 text-xs font-mono">
              <div className="rounded-md border border-[#1f2836] bg-[#161d27] p-2.5">
                <dt className="text-[#7c8ba1]">Parsed</dt>
                <dd className="mt-1 text-[#eef2f7] tabular-nums">
                  {activeSession.packets_parsed.toLocaleString()}
                </dd>
              </div>
              <div className="rounded-md border border-[#1f2836] bg-[#161d27] p-2.5">
                <dt className="text-[#7c8ba1]">Processed</dt>
                <dd className="mt-1 text-[#eef2f7] tabular-nums">
                  {activeSession.packets_processed.toLocaleString()}
                </dd>
              </div>
              <div className="rounded-md border border-[#1f2836] bg-[#161d27] p-2.5">
                <dt className="text-[#7c8ba1]">Skipped / Malformed</dt>
                <dd className="mt-1 text-[#a8b5c6] tabular-nums">
                  {activeSession.packets_skipped} / {activeSession.packets_malformed}
                </dd>
              </div>
              <div className="rounded-md border border-[#1f2836] bg-[#161d27] p-2.5">
                <dt className="text-[#7c8ba1]">Bytes</dt>
                <dd className="mt-1 text-[#eef2f7] tabular-nums">
                  {formatBytes(activeSession.bytes_total)}
                </dd>
              </div>
              <div className="rounded-md border border-[#1f2836] bg-[#161d27] p-2.5">
                <dt className="text-[#7c8ba1]">Flows</dt>
                <dd className="mt-1 text-[#eef2f7] tabular-nums">
                  {activeSession.flows_count.toLocaleString()}
                </dd>
              </div>
              <div className="rounded-md border border-[#1f2836] bg-[#161d27] p-2.5">
                <dt className="text-[#7c8ba1]">Alerts</dt>
                <dd className="mt-1 text-[#eef2f7] tabular-nums">
                  {activeSession.alerts_count.toLocaleString()}
                </dd>
              </div>
            </dl>
          </div>
        )}
      </section>
    </div>
  );
}
