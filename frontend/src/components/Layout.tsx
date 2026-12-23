import {
  Activity,
  FileSearch,
  FolderInput,
  HeartPulse,
  LayoutDashboard,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { NavLink, Outlet } from "react-router";
import { useSessionContext } from "../context/SessionContext";
import { useHealth } from "../hooks/useHealth";
import type { ReplaySpeed } from "../types/umbra";
import { DataOriginBadge, SessionStatusBadge } from "./Badges";
import { ErrorBoundary } from "./ErrorBoundary";

const NAV_ITEMS = [
  { to: "/", label: "Live Dashboard", icon: LayoutDashboard, end: true },
  { to: "/alerts", label: "Alert Detail", icon: ShieldAlert, end: false },
  { to: "/traffic", label: "Traffic Explorer", icon: FileSearch, end: false },
  { to: "/analysis", label: "Analysis Workspace", icon: FolderInput, end: false },
  { to: "/health", label: "Pipeline Health", icon: HeartPulse, end: false },
];

export function Layout() {
  const { health, loading, error, refresh } = useHealth();
  const { sessions, selectedSession, selectedSessionId, setSelectedSessionId, speed, setSpeed } =
    useSessionContext();

  return (
    <div className="min-h-screen bg-[#0a0e13] text-[#eef2f7] flex">
      {/* Left Sidebar — collapses to icons on narrow screens */}
      <aside className="w-16 lg:w-60 shrink-0 border-r border-[#1f2836] bg-[#10151d] flex flex-col sticky top-0 h-screen">
        <div className="px-3 lg:px-4 h-16 border-b border-[#1f2836] flex items-center justify-center lg:justify-between">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#283446] bg-[#161d27] text-[#60a5fa]">
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            </div>
            <div className="hidden lg:block min-w-0">
              <div className="text-sm font-semibold tracking-wider text-[#eef2f7] leading-none">
                UMBRA
              </div>
              <div className="mt-1 text-[10px] font-mono uppercase tracking-wider text-[#7c8ba1]">
                Passive Enclave
              </div>
            </div>
          </div>
          <span className="hidden lg:inline-flex rounded border border-[#283446] bg-[#161d27] px-1.5 py-0.5 font-mono text-[10px] text-[#a8b5c6]">
            RO
          </span>
        </div>

        <nav aria-label="Primary" className="p-2 lg:p-3 flex-1 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                title={item.label}
                aria-label={item.label}
                className={({ isActive }) =>
                  [
                    "flex items-center justify-center lg:justify-start gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium border transition-colors",
                    isActive
                      ? "bg-[#17253a] text-[#eef2f7] border-[#284266]"
                      : "text-[#a8b5c6] hover:bg-[#161d27] hover:text-[#eef2f7] border-transparent",
                  ].join(" ")
                }
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span className="hidden lg:inline truncate">{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="border-t border-[#1f2836] p-2 lg:p-4 text-xs">
          <div className="hidden lg:flex items-center justify-between">
            <span className="text-[#7c8ba1] uppercase font-mono text-[10px] tracking-wider">
              API Status
            </span>
            <button
              type="button"
              onClick={refresh}
              className="inline-flex items-center gap-1 text-[#a8b5c6] hover:text-[#eef2f7] rounded px-1 py-0.5"
              title="Refresh backend health"
            >
              <RefreshCw className="h-3 w-3" aria-hidden="true" />
              <span className="text-[11px]">Refresh</span>
            </button>
          </div>
          <div className="mt-1 lg:mt-2 flex items-center justify-center lg:justify-start gap-2">
            <span
              className={[
                "inline-block h-2 w-2 rounded-full shrink-0",
                loading
                  ? "bg-[#fbbf24]"
                  : health?.status === "ok"
                    ? "bg-[#4ade80]"
                    : "bg-[#f87171]",
              ].join(" ")}
              title={health?.status === "ok" ? "API connected" : "API disconnected"}
            />
            <span className="hidden lg:inline font-mono text-[11px] text-[#eef2f7] truncate">
              {loading
                ? "Checking..."
                : health?.status === "ok"
                  ? `Connected v${health.version}`
                  : "Disconnected"}
            </span>
          </div>
          {error ? (
            <p className="hidden lg:block mt-1.5 font-mono text-[10px] text-[#f87171] break-words">
              {error}
            </p>
          ) : null}
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar: session name, state chip, replay speed, always-visible data_origin badge */}
        <header className="sticky top-0 z-20 min-h-16 border-b border-[#1f2836] bg-[#10151d] px-4 lg:px-6 py-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5 min-w-0">
            <Activity className="h-4 w-4 text-[#60a5fa] shrink-0" aria-hidden="true" />
            {sessions.length > 0 ? (
              <select
                aria-label="Active session"
                value={selectedSessionId}
                onChange={(e) => setSelectedSessionId(e.target.value)}
                className="max-w-[220px] sm:max-w-[280px] truncate rounded-md border border-[#283446] bg-[#161d27] px-2.5 py-1 font-mono text-xs text-[#eef2f7]"
              >
                {sessions.map((s) => (
                  <option key={s.session_id} value={s.session_id}>
                    {s.filename} ({s.session_id.slice(0, 10)})
                  </option>
                ))}
              </select>
            ) : (
              <span className="font-mono text-xs text-[#a8b5c6]">No active session</span>
            )}
            {selectedSession ? (
              <SessionStatusBadge status={selectedSession.status} />
            ) : null}
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex items-center gap-1.5">
              <label
                htmlFor="topbar-speed"
                className="text-[11px] font-mono text-[#7c8ba1] hidden sm:inline"
              >
                Speed
              </label>
              <select
                id="topbar-speed"
                value={speed}
                onChange={(e) => setSpeed(e.target.value as ReplaySpeed)}
                className="rounded-md border border-[#283446] bg-[#161d27] px-2 py-1 font-mono text-xs text-[#eef2f7]"
              >
                <option value="1x">1x</option>
                <option value="10x">10x</option>
                <option value="max">max</option>
              </select>
            </div>

            {selectedSession ? (
              <DataOriginBadge origin={selectedSession.data_origin} />
            ) : (
              <span
                className="inline-flex items-center rounded border border-[#283446] bg-[#161d27] px-2 py-0.5 font-mono text-[11px] tracking-wide text-[#7c8ba1]"
                title="No capture loaded yet"
              >
                NO DATA
              </span>
            )}
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6 max-w-[1440px] w-full mx-auto">
          <ErrorBoundary>
            <Outlet />
          </ErrorBoundary>
        </main>
      </div>
    </div>
  );
}
