import { EmptyState } from "../components/EmptyState";

export function TrafficExplorerPage() {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">Traffic Explorer</h2>
        <p className="mt-1 text-sm text-slate-400">
          Searchable directional flows, per-IP drill-down, and protocol/port breakdowns.
        </p>
      </div>

      <EmptyState
        title="No flow records available"
        description="Directional 5-tuple flow summaries and per-IP statistics appear here once packets are ingested by the FlowTable."
        detail="Milestone 1 shell — FlowTable and /api/flows will be wired in Milestones 2–6."
      />
    </div>
  );
}
