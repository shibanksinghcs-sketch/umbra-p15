import { NavLink, Outlet } from "react-router";
import { useHealth } from "../hooks/useHealth";
import { ErrorBoundary } from "./ErrorBoundary";

const NAV_ITEMS = [
  { to: "/", label: "Live Dashboard", end: true },
  { to: "/alerts", label: "Alert Detail", end: false },
  { to: "/traffic", label: "Traffic Explorer", end: false },
  { to: "/analysis", label: "Analysis Workspace", end: false },
  { to: "/health", label: "Pipeline Health", end: false },
];

export function Layout() {
  const { health, loading, error, refresh } = useHealth();

  return (
    <div className="min-h-screen bg-[#0b0f14] text-slate-200 flex flex-col lg:flex-row">
      <aside className="w-full lg:w-64 shrink-0 border-b lg:border-b-0 lg:border-r border-[#26303d] bg-[#0f141b] flex flex-col">
        <div className="px-5 py-5 border-b border-[#26303d]">
          <div className="flex items-center justify-between">
            <span className="text-base font-semibold tracking-wider text-slate-100">
              UMBRA
            </span>
            <span className="rounded border border-slate-700 bg-slate-800/70 px-2 py-0.5 font-mono text-[11px] text-slate-300">
              PASSIVE
            </span>
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            Unidirectional IP Threat Detection
          </p>
        </div>

        <nav aria-label="Primary" className="p-3 flex-1 space-y-1">
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                [
                  "block rounded-md px-3 py-2 text-sm font-medium transition-colors",
                  isActive
                    ? "bg-[#1b2430] text-slate-100 border border-[#2f3d4f]"
                    : "text-slate-400 hover:bg-[#151c25] hover:text-slate-200 border border-transparent",
                ].join(" ")
              }
            >
              {item.label}
            </NavLink>
          ))}
        </nav>

        <div className="border-t border-[#26303d] p-4 text-xs">
          <div className="flex items-center justify-between">
            <span className="text-slate-400">API Status</span>
            <button
              type="button"
              onClick={refresh}
              className="text-slate-400 hover:text-slate-200 underline underline-offset-2"
            >
              Refresh
            </button>
          </div>
          <div className="mt-2 flex items-center gap-2">
            <span
              className={[
                "inline-block h-2 w-2 rounded-full",
                loading
                  ? "bg-amber-500"
                  : health?.status === "ok"
                    ? "bg-emerald-500"
                    : "bg-rose-500",
              ].join(" ")}
            />
            <span className="font-mono text-slate-200">
              {loading
                ? "Checking..."
                : health?.status === "ok"
                  ? `Connected (v${health.version})`
                  : "Disconnected"}
            </span>
          </div>
          {error ? (
            <p className="mt-1.5 font-mono text-[11px] text-rose-400 break-words">
              {error}
            </p>
          ) : null}
        </div>
      </aside>

      <main className="flex-1 min-w-0">
        <header className="border-b border-[#26303d] bg-[#0f141b] px-6 py-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-sm font-medium text-slate-300">
              One-Way Link Monitoring Enclave
            </h1>
            <p className="text-xs text-slate-500">
              Read-only ingest • Metadata only • No outbound network path
            </p>
          </div>
          <div className="flex items-center gap-3 text-xs font-mono text-slate-400">
            <span>
              Detectors: {health ? health.detectors_enabled.length : "—"}
            </span>
          </div>
        </header>

        <div className="p-6 max-w-7xl mx-auto">
          <ErrorBoundary>
            <Outlet />
          </ErrorBoundary>
        </div>
      </main>
    </div>
  );
}
