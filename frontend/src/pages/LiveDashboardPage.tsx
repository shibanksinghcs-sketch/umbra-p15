import { EmptyState } from "../components/EmptyState";

export function LiveDashboardPage() {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">Live Dashboard</h2>
        <p className="mt-1 text-sm text-slate-400">
          Real-time stream metrics, protocol mix, top talkers, and threat alerts.
        </p>
      </div>

      <EmptyState
        title="No active capture or replay session"
        description="Start a PCAP replay or connect a passive capture session in the Analysis Workspace to observe live packet rates, flow statistics, and labelled threat alerts."
        detail="Milestone 1 shell — streaming session API and WebSocket feeds will be wired in Milestones 5–6."
      />
    </div>
  );
}
