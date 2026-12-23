import {
  ArrowDown,
  ArrowRight,
  ArrowUp,
  ArrowUpDown,
  Search,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { fetchFlows, fetchSessions } from "../api/client";
import { ProtocolChip } from "../components/Badges";
import { EmptyState } from "../components/EmptyState";
import { SkeletonTable } from "../components/Skeleton";
import type { FlowSummaryItem, SessionRecord } from "../types/umbra";
import { formatBytes, formatEpochSeconds } from "../utils/format";

const PAGE_SIZE = 25;

type SortKey =
  | "src_ip"
  | "dst_ip"
  | "protocol"
  | "packets"
  | "bytes"
  | "reverse_seen"
  | "iat_mean";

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

  const [sortKey, setSortKey] = useState<SortKey>("bytes");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");
  const [selectedFlow, setSelectedFlow] = useState<FlowSummaryItem | null>(null);

  const [flows, setFlows] = useState<FlowSummaryItem[]>([]);
  const [total, setTotal] = useState<number>(0);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void fetchSessions(50, 0)
      .then(setSessions)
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

  const sortedFlows = useMemo(() => {
    const copy = [...flows];
    copy.sort((a, b) => {
      const mult = sortDir === "asc" ? 1 : -1;
      switch (sortKey) {
        case "src_ip":
          return mult * a.src_ip.localeCompare(b.src_ip);
        case "dst_ip":
          return mult * a.dst_ip.localeCompare(b.dst_ip);
        case "protocol":
          return mult * a.protocol.localeCompare(b.protocol);
        case "packets":
          return mult * (a.packets - b.packets);
        case "bytes":
          return mult * (a.bytes - b.bytes);
        case "reverse_seen":
          return mult * (Number(a.reverse_seen) - Number(b.reverse_seen));
        case "iat_mean":
          return mult * (a.iat_mean - b.iat_mean);
      }
    });
    return copy;
  }, [flows, sortKey, sortDir]);

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(key);
      setSortDir(key === "src_ip" || key === "dst_ip" || key === "protocol" ? "asc" : "desc");
    }
  };

  const renderSortIcon = (key: SortKey) => {
    if (sortKey !== key) {
      return <ArrowUpDown className="h-3 w-3 opacity-40" aria-hidden="true" />;
    }
    return sortDir === "asc" ? (
      <ArrowUp className="h-3 w-3 text-[#60a5fa]" aria-hidden="true" />
    ) : (
      <ArrowDown className="h-3 w-3 text-[#60a5fa]" aria-hidden="true" />
    );
  };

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
    <div className="space-y-5 relative">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-[#eef2f7]">
          Traffic Explorer
        </h1>
        <p className="mt-0.5 text-xs text-[#a8b5c6]">
          Directional 5-tuple flow table. Click an IP to filter or click any row to open flow details.
        </p>
      </div>

      {/* Filter Toolbar */}
      <section className="rounded-lg border border-[#1f2836] bg-[#10151d] p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 items-end">
        <div>
          <label className="block text-[11px] font-mono text-[#7c8ba1] mb-1" htmlFor="flow-session">
            Session
          </label>
          <select
            id="flow-session"
            value={sessionId}
            onChange={(e) => {
              setSessionId(e.target.value);
              setOffset(0);
            }}
            className="w-full rounded-md border border-[#283446] bg-[#161d27] px-2.5 py-1.5 font-mono text-xs text-[#eef2f7]"
          >
            <option value="">All sessions</option>
            {sessions.map((s) => (
              <option key={s.session_id} value={s.session_id}>
                {s.filename} ({s.session_id.slice(0, 10)})
              </option>
            ))}
          </select>
        </div>

        <div>
          <label className="block text-[11px] font-mono text-[#7c8ba1] mb-1" htmlFor="flow-ip">
            IP Search
          </label>
          <div className="relative">
            <Search
              className="h-3.5 w-3.5 text-[#7c8ba1] absolute left-2.5 top-2"
              aria-hidden="true"
            />
            <input
              id="flow-ip"
              type="text"
              placeholder="e.g. 198.51.100.88"
              value={ipFilter}
              onChange={(e) => {
                setIpFilter(e.target.value);
                setOffset(0);
              }}
              className="w-full rounded-md border border-[#283446] bg-[#161d27] pl-8 pr-2.5 py-1.5 font-mono text-xs text-[#eef2f7]"
            />
          </div>
        </div>

        <div>
          <label className="block text-[11px] font-mono text-[#7c8ba1] mb-1" htmlFor="flow-proto">
            Protocol
          </label>
          <select
            id="flow-proto"
            value={protocol}
            onChange={(e) => {
              setProtocol(e.target.value);
              setOffset(0);
            }}
            className="w-full rounded-md border border-[#283446] bg-[#161d27] px-2.5 py-1.5 font-mono text-xs text-[#eef2f7]"
          >
            <option value="">All</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
            <option value="ICMPv6">ICMPv6</option>
          </select>
        </div>

        <div>
          <label className="block text-[11px] font-mono text-[#7c8ba1] mb-1" htmlFor="flow-port">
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
            className="w-full rounded-md border border-[#283446] bg-[#161d27] px-2.5 py-1.5 font-mono text-xs text-[#eef2f7]"
          />
        </div>

        <div>
          <label className="block text-[11px] font-mono text-[#7c8ba1] mb-1" htmlFor="flow-rev">
            Reverse Seen
          </label>
          <select
            id="flow-rev"
            value={reverseSeen}
            onChange={(e) => {
              setReverseSeen(e.target.value);
              setOffset(0);
            }}
            className="w-full rounded-md border border-[#283446] bg-[#161d27] px-2.5 py-1.5 font-mono text-xs text-[#eef2f7]"
          >
            <option value="">Any</option>
            <option value="true">Yes</option>
            <option value="false">No (one-way)</option>
          </select>
        </div>

        <button
          type="button"
          onClick={clearFilters}
          className="rounded-md border border-[#283446] bg-[#161d27] px-3 py-1.5 text-xs font-medium text-[#eef2f7] hover:bg-[#1d2633]"
        >
          Clear Filters
        </button>
      </section>

      {error ? (
        <div className="rounded-md border border-[#b91c1c] bg-[#211013] p-3.5 font-mono text-xs text-[#fecaca]">
          {error}
        </div>
      ) : null}

      {loading ? (
        <SkeletonTable rows={8} />
      ) : flows.length === 0 ? (
        <EmptyState
          title="No matching directional flows"
          description="No flow records match the current filters. Start a replay in the Analysis Workspace or clear active filters."
          actionLabel="Start a replay"
          actionTo="/analysis"
        />
      ) : (
        <section className="rounded-lg border border-[#1f2836] bg-[#10151d] overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1f2836] px-4 py-3 text-xs text-[#a8b5c6]">
            <span className="font-mono">
              Showing {offset + 1}–{Math.min(offset + flows.length, total)} of{" "}
              {total.toLocaleString()} flows
            </span>
            <div className="flex flex-wrap items-center gap-2 font-mono">
              {Object.entries(protocolBreakdown).map(([p, c]) => (
                <span key={p} className="inline-flex items-center gap-1.5">
                  <ProtocolChip protocol={p} />
                  <span className="text-[#a8b5c6]">{c}</span>
                </span>
              ))}
            </div>
          </div>

          <div className="overflow-auto max-h-[560px]">
            <table className="w-full text-left text-xs border-collapse">
              <thead className="sticky top-0 z-10 bg-[#161d27] border-b border-[#283446] text-[#a8b5c6]">
                <tr>
                  <th className="py-2.5 px-3 font-medium">
                    <button
                      type="button"
                      onClick={() => toggleSort("src_ip")}
                      className="inline-flex items-center gap-1 hover:text-[#eef2f7]"
                    >
                      Source {renderSortIcon("src_ip")}
                    </button>
                  </th>
                  <th className="py-2.5 px-1 w-6" aria-label="Direction" />
                  <th className="py-2.5 px-3 font-medium">
                    <button
                      type="button"
                      onClick={() => toggleSort("dst_ip")}
                      className="inline-flex items-center gap-1 hover:text-[#eef2f7]"
                    >
                      Destination {renderSortIcon("dst_ip")}
                    </button>
                  </th>
                  <th className="py-2.5 px-3 font-medium">
                    <button
                      type="button"
                      onClick={() => toggleSort("protocol")}
                      className="inline-flex items-center gap-1 hover:text-[#eef2f7]"
                    >
                      Proto {renderSortIcon("protocol")}
                    </button>
                  </th>
                  <th className="py-2.5 px-3 font-medium text-right">
                    <button
                      type="button"
                      onClick={() => toggleSort("packets")}
                      className="inline-flex items-center gap-1 hover:text-[#eef2f7]"
                    >
                      Packets {renderSortIcon("packets")}
                    </button>
                  </th>
                  <th className="py-2.5 px-3 font-medium text-right">
                    <button
                      type="button"
                      onClick={() => toggleSort("bytes")}
                      className="inline-flex items-center gap-1 hover:text-[#eef2f7]"
                    >
                      Bytes {renderSortIcon("bytes")}
                    </button>
                  </th>
                  <th className="py-2.5 px-3 font-medium">
                    <button
                      type="button"
                      onClick={() => toggleSort("reverse_seen")}
                      className="inline-flex items-center gap-1 hover:text-[#eef2f7]"
                    >
                      Reverse {renderSortIcon("reverse_seen")}
                    </button>
                  </th>
                  <th className="py-2.5 px-3 font-medium text-right">
                    <button
                      type="button"
                      onClick={() => toggleSort("iat_mean")}
                      className="inline-flex items-center gap-1 hover:text-[#eef2f7]"
                    >
                      Mean IAT {renderSortIcon("iat_mean")}
                    </button>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f2836] font-mono">
                {sortedFlows.map((flow) => {
                  const isSelected = selectedFlow?.flow_id === flow.flow_id;
                  return (
                    <tr
                      key={`${flow.session_id}-${flow.flow_id}`}
                      onClick={() => setSelectedFlow(flow)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? "bg-[#17253a]" : "hover:bg-[#161d27]"
                      }`}
                    >
                      <td className="py-2 px-3 whitespace-nowrap">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            selectIp(flow.src_ip);
                          }}
                          className="text-[#60a5fa] hover:underline"
                        >
                          {flow.src_ip}
                        </button>
                        <span className="text-[#7c8ba1]">:{flow.src_port}</span>
                      </td>
                      <td className="py-2 px-1 text-[#7c8ba1]">
                        <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </td>
                      <td className="py-2 px-3 whitespace-nowrap">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            selectIp(flow.dst_ip);
                          }}
                          className="text-[#60a5fa] hover:underline"
                        >
                          {flow.dst_ip}
                        </button>
                        <span className="text-[#7c8ba1]">:{flow.dst_port}</span>
                      </td>
                      <td className="py-2 px-3">
                        <ProtocolChip protocol={flow.protocol} />
                      </td>
                      <td className="py-2 px-3 text-right tabular-nums text-[#eef2f7]">
                        {flow.packets.toLocaleString()}
                      </td>
                      <td className="py-2 px-3 text-right tabular-nums text-[#a8b5c6]">
                        {formatBytes(flow.bytes)}
                      </td>
                      <td className="py-2 px-3">
                        <span
                          className={`inline-flex rounded border px-1.5 py-0.5 text-[10px] uppercase ${
                            flow.reverse_seen
                              ? "border-[#2f6f52] bg-[#10241b] text-[#bbf7d0]"
                              : "border-[#b45309] bg-[#2a1f0b] text-[#fde68a]"
                          }`}
                        >
                          {flow.reverse_seen ? "yes" : "one-way"}
                        </span>
                      </td>
                      <td className="py-2 px-3 text-right tabular-nums text-[#a8b5c6]">
                        {flow.iat_mean.toFixed(4)} s
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between px-4 py-3 border-t border-[#1f2836] text-xs">
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}
              className="rounded-md border border-[#283446] bg-[#161d27] px-3 py-1.5 text-[#eef2f7] hover:bg-[#1d2633] disabled:opacity-40"
            >
              Previous
            </button>
            <span className="font-mono text-[#7c8ba1]">
              Page {Math.floor(offset / PAGE_SIZE) + 1} of{" "}
              {Math.max(1, Math.ceil(total / PAGE_SIZE))}
            </span>
            <button
              type="button"
              disabled={offset + PAGE_SIZE >= total}
              onClick={() => setOffset((o) => o + PAGE_SIZE)}
              className="rounded-md border border-[#283446] bg-[#161d27] px-3 py-1.5 text-[#eef2f7] hover:bg-[#1d2633] disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </section>
      )}

      {/* Right-side Flow Detail Drawer */}
      {selectedFlow ? (
        <div
          className="fixed inset-y-0 right-0 z-40 w-full max-w-md border-l border-[#283446] bg-[#10151d] p-5 shadow-2xl overflow-y-auto space-y-5"
          role="dialog"
          aria-label="Flow details"
        >
          <div className="flex items-start justify-between gap-2 border-b border-[#1f2836] pb-3">
            <div>
              <h2 className="text-sm font-semibold text-[#eef2f7]">Flow Details</h2>
              <p className="mt-0.5 font-mono text-[11px] text-[#7c8ba1] break-all">
                {selectedFlow.flow_id}
              </p>
            </div>
            <button
              type="button"
              onClick={() => setSelectedFlow(null)}
              aria-label="Close flow details"
              className="rounded-md p-1 text-[#a8b5c6] hover:bg-[#161d27] hover:text-[#eef2f7]"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          <div className="rounded-md border border-[#283446] bg-[#161d27] p-3 font-mono text-xs text-[#eef2f7] flex items-center justify-between gap-2 flex-wrap">
            <span>
              {selectedFlow.src_ip}:{selectedFlow.src_port}
            </span>
            <ArrowRight className="h-3.5 w-3.5 text-[#60a5fa]" aria-hidden="true" />
            <span>
              {selectedFlow.dst_ip}:{selectedFlow.dst_port}
            </span>
          </div>

          <dl className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="rounded-md border border-[#1f2836] bg-[#161d27] p-2.5">
              <dt className="text-[10px] uppercase text-[#7c8ba1]">Protocol</dt>
              <dd className="mt-1">
                <ProtocolChip protocol={selectedFlow.protocol} />
              </dd>
            </div>
            <div className="rounded-md border border-[#1f2836] bg-[#161d27] p-2.5">
              <dt className="text-[10px] uppercase text-[#7c8ba1]">Reverse Seen</dt>
              <dd className="mt-1 text-[#eef2f7]">
                {selectedFlow.reverse_seen ? "Yes (bidirectional)" : "No (one-way)"}
              </dd>
            </div>
            <div className="rounded-md border border-[#1f2836] bg-[#161d27] p-2.5">
              <dt className="text-[10px] uppercase text-[#7c8ba1]">Packets</dt>
              <dd className="mt-1 tabular-nums text-[#eef2f7]">
                {selectedFlow.packets.toLocaleString()}
              </dd>
            </div>
            <div className="rounded-md border border-[#1f2836] bg-[#161d27] p-2.5">
              <dt className="text-[10px] uppercase text-[#7c8ba1]">Bytes</dt>
              <dd className="mt-1 tabular-nums text-[#eef2f7]">
                {formatBytes(selectedFlow.bytes)}
              </dd>
            </div>
            <div className="rounded-md border border-[#1f2836] bg-[#161d27] p-2.5">
              <dt className="text-[10px] uppercase text-[#7c8ba1]">Mean IAT</dt>
              <dd className="mt-1 tabular-nums text-[#eef2f7]">
                {selectedFlow.iat_mean.toFixed(6)} s
              </dd>
            </div>
            <div className="rounded-md border border-[#1f2836] bg-[#161d27] p-2.5">
              <dt className="text-[10px] uppercase text-[#7c8ba1]">IAT Stddev</dt>
              <dd className="mt-1 tabular-nums text-[#eef2f7]">
                {selectedFlow.iat_stddev.toFixed(6)} s
              </dd>
            </div>
          </dl>

          <div className="space-y-1.5 text-xs font-mono">
            <div className="text-[10px] uppercase text-[#7c8ba1]">Timestamps</div>
            <div className="text-[#a8b5c6]">
              First: <span className="text-[#eef2f7]">{formatEpochSeconds(selectedFlow.first_ts)}</span>
            </div>
            <div className="text-[#a8b5c6]">
              Last: <span className="text-[#eef2f7]">{formatEpochSeconds(selectedFlow.last_ts)}</span>
            </div>
            <div className="text-[#a8b5c6]">
              Session: <span className="text-[#eef2f7]">{selectedFlow.session_id}</span>
            </div>
          </div>

          <div className="space-y-2">
            <div className="text-[10px] uppercase font-mono text-[#7c8ba1]">
              TCP Flag Counts
            </div>
            {Object.keys(selectedFlow.tcp_flags).length === 0 ? (
              <p className="text-xs text-[#7c8ba1]">No TCP flags recorded on this flow.</p>
            ) : (
              <div className="flex flex-wrap gap-2 font-mono text-xs">
                {Object.entries(selectedFlow.tcp_flags).map(([flag, count]) => (
                  <span
                    key={flag}
                    className="rounded border border-[#283446] bg-[#161d27] px-2 py-1 text-[#eef2f7]"
                  >
                    {flag}: <span className="text-[#60a5fa]">{count}</span>
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
