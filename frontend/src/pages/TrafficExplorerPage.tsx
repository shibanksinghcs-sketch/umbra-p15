import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { fetchFlows, fetchSessions } from "../api/client";
import { EmptyState } from "../components/EmptyState";
import type { FlowSummaryItem, SessionRecord } from "../types/umbra";
import { formatBytes } from "../utils/format";

const PAGE_SIZE = 25;

export function TrafficExplorerPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [sessions, setSessions] = useState<SessionRecord[]>([]);
  const [sessionId, setSessionId] = useState<string>(searchParams.get("session_id") ?? "");
  const [ipFilter, setIpFilter] = useState<string>(searchParams.get("ip") ?? "");
  const [protocol, setProtocol] = useState<string>(searchParams.get("protocol") ?? "");
  const [portInput, setPortInput] = useState<string>(searchParams.get("port") ?? "");
  const [reverseSeen, setReverseSeen] = useState<string>(
    searchParams.get("reverse_seen") ?? ""
  );
  const [offset, setOffset] = useState<number>(0);

  const [flows, setFlows] = useState<FlowSummaryItem[]>([]);
  const [total, setTotal] = useState<number>(0);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void fetchSessions(50, 0)
      .then((list) => {
        setSessions(list);
      })
      .catch(() => {});
  }, []);

  const loadFlows = useCallback(async () => {
    setLoading(true);
    setError(null);
    const parsedPort = portInput.trim() ? Number(portInput.trim()) : undefined;
    try {
      const res = await fetchFlows({
        session_id: sessionId || undefined,
        ip: ipFilter.trim() || undefined,
        protocol: protocol || undefined,
        port: Number.isFinite(parsedPort) ? parsedPort : undefined,
        reverse_seen:
          reverseSeen === "true" ? true : reverseSeen === "false" ? false : undefined,
        limit: PAGE_SIZE,
        offset,
      });
      setFlows(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load flows");
    } finally {
      setLoading(false);
    }
  }, [sessionId, ipFilter, protocol, portInput, reverseSeen, offset]);

  useEffect(() => {
    void loadFlows();
  }, [loadFlows]);

  const selectIp = (ip: string) => {
    setIpFilter(ip);
    setOffset(0);
    const next = new URLSearchParams(searchParams);
    next.set("ip", ip);
    setSearchParams(next);
  };

  const clearFilters = () => {
    setSessionId("");
    setIpFilter("");
    setProtocol("");
    setPortInput("");
    setReverseSeen("");
    setOffset(0);
    setSearchParams({});
  };

  const protocolBreakdown = flows.reduce<Record<string, number>>((acc, f) => {
    acc[f.protocol] = (acc[f.protocol] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">Traffic Explorer</h2>
        <p className="mt-1 text-sm text-slate-400">
          Searchable directional 5-tuple flows. Click any IP address to drill down.
        </p>
      </div>

      {/* Filters */}
      <section className="rounded-lg border border-[#26303d] bg-[#11161d] p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 items-end">
        <div>
          <label className="block text-xs text-slate-400 mb-1" htmlFor="flow-session">
            Session
          </label>
          <select
            id="flow-session"
            value={sessionId}
            onChange={(e) => {
              setSessionId(e.target.value);
              setOffset(0);
            }}
            className="w-full rounded border border-[#2b3746] bg-[#0b0f14] px-2.5 py-1.5 font-mono text-xs text-slate-200"
          >
            <option value="">All sessions</option>
            {sessions.map((s) => (
              <option key={s.session_id} value={s.session_id}>
                {s.filename} ({s.session_id})
              </option>
            ))}
          </select>
        </div>

        <div>
          <label className="block text-xs text-slate-400 mb-1" htmlFor="flow-ip">
            IP Address
          </label>
          <input
            id="flow-ip"
            type="text"
            placeholder="e.g. 198.51.100.88"
            value={ipFilter}
            onChange={(e) => {
              setIpFilter(e.target.value);
              setOffset(0);
            }}
            className="w-full rounded border border-[#2b3746] bg-[#0b0f14] px-2.5 py-1.5 font-mono text-xs text-slate-200"
          />
        </div>

        <div>
          <label className="block text-xs text-slate-400 mb-1" htmlFor="flow-proto">
            Protocol
          </label>
          <select
            id="flow-proto"
            value={protocol}
            onChange={(e) => {
              setProtocol(e.target.value);
              setOffset(0);
            }}
            className="w-full rounded border border-[#2b3746] bg-[#0b0f14] px-2.5 py-1.5 font-mono text-xs text-slate-200"
          >
            <option value="">All</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
            <option value="ICMPv6">ICMPv6</option>
          </select>
        </div>

        <div>
          <label className="block text-xs text-slate-400 mb-1" htmlFor="flow-port">
            Port
          </label>
          <input
            id="flow-port"
            type="number"
            min={0}
            max={65535}
            placeholder="e.g. 443"
            value={portInput}
            onChange={(e) => {
              setPortInput(e.target.value);
              setOffset(0);
            }}
            className="w-full rounded border border-[#2b3746] bg-[#0b0f14] px-2.5 py-1.5 font-mono text-xs text-slate-200"
          />
        </div>

        <div>
          <label className="block text-xs text-slate-400 mb-1" htmlFor="flow-rev">
            Reverse Seen
          </label>
          <select
            id="flow-rev"
            value={reverseSeen}
            onChange={(e) => {
              setReverseSeen(e.target.value);
              setOffset(0);
            }}
            className="w-full rounded border border-[#2b3746] bg-[#0b0f14] px-2.5 py-1.5 font-mono text-xs text-slate-200"
          >
            <option value="">Any</option>
            <option value="true">Yes</option>
            <option value="false">No (one-way)</option>
          </select>
        </div>

        <div className="flex gap-2">
          <button
            type="button"
            onClick={clearFilters}
            className="w-full rounded border border-[#2f3d4f] bg-[#1b2430] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-[#232f3f]"
          >
            Clear
          </button>
        </div>
      </section>

      {error ? (
        <div className="rounded border border-rose-800/70 bg-[#141118] p-4 font-mono text-xs text-rose-300">
          {error}
        </div>
      ) : null}

      {loading ? (
        <div className="rounded-lg border border-[#26303d] bg-[#11161d] p-8 text-center text-sm text-slate-400">
          Loading flow summaries...
        </div>
      ) : flows.length === 0 ? (
        <EmptyState
          title="No matching directional flows"
          description="No flow records match the current filters. Run a replay in the Analysis Workspace or clear active filters."
        />
      ) : (
        <section className="rounded-lg border border-[#26303d] bg-[#11161d] p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
            <span className="font-mono">
              Showing {offset + 1}–{Math.min(offset + flows.length, total)} of {total} flows
            </span>
            <div className="flex flex-wrap gap-3 font-mono">
              {Object.entries(protocolBreakdown).map(([p, c]) => (
                <span key={p}>
                  {p}: {c}
                </span>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#26303d] text-slate-400">
                <tr>
                  <th className="py-2 pr-3 font-medium">Source</th>
                  <th className="py-2 pr-3 font-medium">Destination</th>
                  <th className="py-2 pr-3 font-medium">Proto</th>
                  <th className="py-2 pr-3 font-medium">Packets</th>
                  <th className="py-2 pr-3 font-medium">Bytes</th>
                  <th className="py-2 pr-3 font-medium">Reverse Seen</th>
                  <th className="py-2 font-medium">Mean IAT</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1e2733] font-mono">
                {flows.map((flow) => (
                  <tr key={`${flow.session_id}-${flow.flow_id}`}>
                    <td className="py-2 pr-3">
                      <button
                        type="button"
                        onClick={() => selectIp(flow.src_ip)}
                        className="text-sky-300 hover:underline"
                      >
                        {flow.src_ip}
                      </button>
                      <span className="text-slate-500">:{flow.src_port}</span>
                    </td>
                    <td className="py-2 pr-3">
                      <button
                        type="button"
                        onClick={() => selectIp(flow.dst_ip)}
                        className="text-sky-300 hover:underline"
                      >
                        {flow.dst_ip}
                      </button>
                      <span className="text-slate-500">:{flow.dst_port}</span>
                    </td>
                    <td className="py-2 pr-3 text-slate-300">{flow.protocol}</td>
                    <td className="py-2 pr-3 tabular-nums text-slate-100">{flow.packets}</td>
                    <td className="py-2 pr-3 tabular-nums text-slate-300">
                      {formatBytes(flow.bytes)}
                    </td>
                    <td className="py-2 pr-3 text-slate-400">
                      {flow.reverse_seen ? "yes" : "no"}
                    </td>
                    <td className="py-2 tabular-nums text-slate-400">
                      {flow.iat_mean.toFixed(4)} s
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between pt-2 border-t border-[#1e2733] text-xs">
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}
              className="rounded border border-[#2b3746] bg-[#151c25] px-3 py-1.5 text-slate-200 disabled:opacity-40"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={offset + PAGE_SIZE >= total}
              onClick={() => setOffset((o) => o + PAGE_SIZE)}
              className="rounded border border-[#2b3746] bg-[#151c25] px-3 py-1.5 text-slate-200 disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </section>
      )}
    </div>
  );
}
