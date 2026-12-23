import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AlertFeed } from "../components/AlertFeed";
import {
  ConfidenceMeter,
  DataOriginBadge,
  SeverityBadge,
} from "../components/Badges";
import { EmptyState } from "../components/EmptyState";
import { SessionProvider } from "../context/SessionContext";
import { AnalysisWorkspacePage } from "../pages/AnalysisWorkspacePage";
import type { Alert } from "../types/umbra";

afterEach(() => {
  cleanup();
});

const MOCK_ALERT: Alert = {
  alert_id: "alt-test1234",
  timestamp: "2026-01-01T12:00:00Z",
  flow_id: "flow-1",
  flow_ids: ["flow-1"],
  src_ip: "198.51.100.25",
  dst_ip: "192.168.10.50",
  src_port: null,
  dst_port: 80,
  protocol: "TCP",
  threat_class: "ddos",
  severity: "high",
  confidence: 0.78,
  evidence_level_summary: { observed: 2, indicator: 1, inferred: 0, highest: "indicator" },
  detector: "ddos",
  model_version: "0.1.0-rules",
  evidence: [
    {
      feature: "syn_only_ratio",
      value: 1.0,
      threshold: 0.7,
      description: "Fraction of TCP packets carrying SYN without ACK",
      evidence_level: "observed",
    },
  ],
  explanation: "Detected TCP SYN flood targeting 192.168.10.50.",
  recommended_steps: ["Verify edge ACLs"],
  visibility_notes: [
    "Reverse-direction SYN-ACK/ACK traffic not observed; victim saturation cannot be directly confirmed.",
  ],
  detection_latency_ms: 1.25,
  data_origin: "SYNTHETIC",
  session_id: "ses-test",
  first_evidence_ts: 1700000000,
  last_evidence_ts: 1700000004,
  confidence_breakdown: { raw_score: 0.91, visibility_factor: 0.85, final_confidence: 0.78 },
};

describe("UMBRA shared UI components", () => {
  it("renders SeverityBadge, DataOriginBadge, and ConfidenceMeter", () => {
    render(
      <div>
        <SeverityBadge severity="critical" />
        <DataOriginBadge origin="SYNTHETIC" />
        <DataOriginBadge origin="REAL_CAPTURE" />
        <ConfidenceMeter confidence={0.82} />
      </div>
    );

    expect(screen.getByText("critical")).toBeInTheDocument();
    expect(screen.getByText("SYNTHETIC")).toBeInTheDocument();
    expect(screen.getByText("REAL")).toBeInTheDocument();
    expect(screen.getByText("0.82 (82%)")).toBeInTheDocument();
  });

  it("renders EmptyState cleanly when no data exists", () => {
    render(
      <EmptyState
        title="Run the benchmark (Milestone 8)"
        description="No benchmark data yet."
      />
    );
    expect(screen.getByText("Run the benchmark (Milestone 8)")).toBeInTheDocument();
    expect(screen.getByText("No benchmark data yet.")).toBeInTheDocument();
  });

  it("renders AlertFeed from mock alert payload with severity, origin, confidence, and visibility note", () => {
    render(
      <MemoryRouter>
        <AlertFeed alerts={[MOCK_ALERT]} />
      </MemoryRouter>
    );

    expect(screen.getByText("high")).toBeInTheDocument();
    expect(screen.getByText("SYNTHETIC")).toBeInTheDocument();
    expect(screen.getByText("ddos")).toBeInTheDocument();
    expect(screen.getByText("0.78 (78%)")).toBeInTheDocument();
    expect(screen.getByText(/Detected TCP SYN flood targeting/i)).toBeInTheDocument();
    expect(screen.getByText(/Reverse-direction SYN-ACK\/ACK traffic not observed/i)).toBeInTheDocument();
  });

  it("renders explicit empty state in AlertFeed when alerts list is empty", () => {
    render(
      <MemoryRouter>
        <AlertFeed alerts={[]} />
      </MemoryRouter>
    );
    expect(screen.getByText("No alerts recorded for this session")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Start a replay/i })).toBeInTheDocument();
  });

  it("renders EmptyState action link when provided", () => {
    render(
      <MemoryRouter>
        <EmptyState
          title="Nothing yet"
          description="Empty description."
          actionLabel="Start a replay"
          actionTo="/analysis"
        />
      </MemoryRouter>
    );
    expect(screen.getByRole("link", { name: /Start a replay/i })).toHaveAttribute(
      "href",
      "/analysis"
    );
  });

  it("requires explicit data_origin selection on upload form in AnalysisWorkspacePage", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => [],
    });
    vi.stubGlobal("fetch", fetchMock);

    try {
      render(
        <SessionProvider>
          <MemoryRouter>
            <AnalysisWorkspacePage />
          </MemoryRouter>
        </SessionProvider>
      );

      const submitBtn = screen.getByRole("button", { name: /Upload & Start Replay/i });
      expect(submitBtn).toBeDisabled();
      expect(screen.getByText(/\* \(Required\)/i)).toBeInTheDocument();
      const radios = screen.getAllByRole("radio") as HTMLInputElement[];
      expect(radios.every((r) => !r.checked)).toBe(true);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
