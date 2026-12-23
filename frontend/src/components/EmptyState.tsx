import type { ReactNode } from "react";
import { Link } from "react-router";

interface EmptyStateProps {
  title: string;
  description: string;
  detail?: string;
  icon?: ReactNode;
  actionLabel?: string;
  actionTo?: string;
  onAction?: () => void;
}

export function EmptyState({
  title,
  description,
  detail,
  icon,
  actionLabel,
  actionTo,
  onAction,
}: EmptyStateProps) {
  return (
    <div className="rounded-lg border border-[#1f2836] bg-[#10151d] p-8 text-center">
      {icon ? (
        <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-md border border-[#283446] bg-[#161d27] text-[#a8b5c6]">
          {icon}
        </div>
      ) : null}
      <h2 className="text-base font-semibold text-[#eef2f7]">{title}</h2>
      <p className="mx-auto mt-2 max-w-xl text-sm text-[#a8b5c6]">{description}</p>
      {detail ? (
        <p className="mt-2.5 font-mono text-xs text-[#7c8ba1]">{detail}</p>
      ) : null}
      {actionLabel && actionTo ? (
        <Link
          to={actionTo}
          className="mt-5 inline-flex items-center rounded-md border border-[#3b82f6] bg-[#17253a] px-4 py-2 text-xs font-medium text-[#eef2f7] hover:bg-[#1e314d] transition-colors"
        >
          {actionLabel}
        </Link>
      ) : actionLabel && onAction ? (
        <button
          type="button"
          onClick={onAction}
          className="mt-5 inline-flex items-center rounded-md border border-[#3b82f6] bg-[#17253a] px-4 py-2 text-xs font-medium text-[#eef2f7] hover:bg-[#1e314d] transition-colors"
        >
          {actionLabel}
        </button>
      ) : null}
    </div>
  );
}
