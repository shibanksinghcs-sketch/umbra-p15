export function SkeletonLine({ className = "h-4 w-full" }: { className?: string }) {
  return <div className={`rounded bg-[#1a2230] ${className}`} aria-hidden="true" />;
}

export function SkeletonCardGrid({ count = 4 }: { count?: number }) {
  return (
    <div
      className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4"
      aria-busy="true"
      aria-label="Loading metrics"
    >
      {Array.from({ length: count }).map((_, idx) => (
        <div
          key={idx}
          className="rounded-lg border border-[#1f2836] bg-[#10151d] p-4 space-y-3"
        >
          <SkeletonLine className="h-3 w-24" />
          <SkeletonLine className="h-7 w-28" />
          <SkeletonLine className="h-6 w-full" />
        </div>
      ))}
    </div>
  );
}

export function SkeletonPanel({ heightClass = "h-56" }: { heightClass?: string }) {
  return (
    <div
      className={`rounded-lg border border-[#1f2836] bg-[#10151d] p-5 ${heightClass} flex flex-col justify-between`}
      aria-busy="true"
      aria-label="Loading panel"
    >
      <SkeletonLine className="h-4 w-40" />
      <SkeletonLine className="h-full w-full mt-4" />
    </div>
  );
}

export function SkeletonTable({ rows = 6 }: { rows?: number }) {
  return (
    <div
      className="rounded-lg border border-[#1f2836] bg-[#10151d] p-4 space-y-3"
      aria-busy="true"
      aria-label="Loading table rows"
    >
      <SkeletonLine className="h-4 w-1/3" />
      {Array.from({ length: rows }).map((_, idx) => (
        <SkeletonLine key={idx} className="h-8 w-full" />
      ))}
    </div>
  );
}
