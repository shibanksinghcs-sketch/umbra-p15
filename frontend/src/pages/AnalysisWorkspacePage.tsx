import { EmptyState } from "../components/EmptyState";

export function AnalysisWorkspacePage() {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">Analysis Workspace</h2>
        <p className="mt-1 text-sm text-slate-400">
          Upload PCAP/PCAPNG captures, select sample datasets, control replay speed, and export session reports.
        </p>
      </div>

      <EmptyState
        title="Upload and replay controls not yet active"
        description="Capture upload validation, replay speed controls (1x / 10x / max), and JSON/HTML/PDF report exports will be available once the session pipeline is active."
        detail="Milestone 1 shell — /api/sessions and report export will be wired in Milestones 5–8."
      />
    </div>
  );
}
