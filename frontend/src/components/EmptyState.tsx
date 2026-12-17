interface EmptyStateProps {
  title: string;
  description: string;
  detail?: string;
}

export function EmptyState({ title, description, detail }: EmptyStateProps) {
  return (
    <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-8 text-center">
      <h2 className="text-base font-semibold text-slate-100">{title}</h2>
      <p className="mx-auto mt-2 max-w-xl text-sm text-slate-400">{description}</p>
      {detail ? (
        <p className="mt-3 font-mono text-xs text-slate-500">{detail}</p>
      ) : null}
    </div>
  );
}
