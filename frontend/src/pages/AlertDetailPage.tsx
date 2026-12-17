import { useParams } from "react-router";
import { EmptyState } from "../components/EmptyState";

export function AlertDetailPage() {
  const { id } = useParams<{ id?: string }>();

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">Alert Detail</h2>
        <p className="mt-1 text-sm text-slate-400">
          Confidence breakdown, evidence timeline, feature-vs-threshold inspection, and visibility notes.
        </p>
      </div>

      <EmptyState
        title={id ? `Alert ${id} not loaded` : "No alert selected"}
        description="Select an alert from the Live Dashboard to inspect observed features, indicator weights, contributing flows, and missing-evidence visibility notes."
        detail="Milestone 1 shell — alert persistence and evidence endpoints will be wired in Milestones 4–6."
      />
    </div>
  );
}
