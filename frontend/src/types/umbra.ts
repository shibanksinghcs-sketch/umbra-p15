export type ThreatClass =
  | "ddos"
  | "scanning"
  | "beaconing"
  | "dga_dns"
  | "exfiltration"
  | "encrypted_malware";

export type Severity = "low" | "medium" | "high" | "critical";
export type EvidenceLevel = "observed" | "indicator" | "inferred";
export type DataOrigin = "REAL_CAPTURE" | "SYNTHETIC" | "LIVE";
export type ReplaySpeed = "1x" | "10x" | "max";
export type SessionStatus =
  | "queued"
  | "running"
  | "paused"
  | "completed"
  | "stopped"
  | "failed";

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  passive_only: boolean;
  timestamp: string;
  detectors_enabled: string[];
}

export interface EvidenceItem {
  feature: string;
  value: number | string | boolean;
  threshold: number | string | boolean;
  description: string;
  evidence_level: EvidenceLevel;
}

export interface EvidenceLevelSummary {
  observed: number;
  indicator: number;
  inferred: number;
  highest: EvidenceLevel;
}

export interface Alert {
  alert_id: string;
  timestamp: string;
  flow_id: string | null;
  flow_ids: string[];
  src_ip: string | null;
  dst_ip: string | null;
  src_port: number | null;
  dst_port: number | null;
  protocol: string;
  threat_class: ThreatClass;
  severity: Severity;
  confidence: number;
  evidence_level_summary: EvidenceLevelSummary;
  detector: string;
  model_version: string;
  evidence: EvidenceItem[];
  explanation: string;
  recommended_steps: string[];
  visibility_notes: string[];
  detection_latency_ms: number;
  data_origin: DataOrigin;
  session_id: string;
  first_evidence_ts: number | null;
  last_evidence_ts: number | null;
  confidence_breakdown: Record<string, number>;
}

export interface PaginatedAlerts {
  items: Alert[];
  total: number;
  limit: number;
  offset: number;
}

export interface SessionRecord {
  session_id: string;
  status: SessionStatus;
  source_type: "upload" | "sample";
  source_path: string;
  filename: string;
  speed: ReplaySpeed;
  data_origin: DataOrigin;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  error: string | null;
  packets_parsed: number;
  packets_processed: number;
  packets_skipped: number;
  packets_malformed: number;
  bytes_total: number;
  flows_count: number;
  alerts_count: number;
}

export interface SampleInfo {
  name: string;
  size_bytes: number;
  has_manifest: boolean;
  data_origin: DataOrigin;
  expected_threat_classes: string[];
}

export interface FlowSummaryItem {
  session_id: string;
  flow_id: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  protocol: string;
  packets: number;
  bytes: number;
  first_ts: number;
  last_ts: number;
  reverse_seen: boolean;
  tcp_flags: Record<string, number>;
  iat_mean: number;
  iat_stddev: number;
  updated_at: string;
}

export interface PaginatedFlows {
  items: FlowSummaryItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface TopTalker {
  ip: string;
  packets: number;
  bytes: number;
}

export interface TrafficPoint {
  ts: number;
  pps: number;
  bps: number;
  packets: number;
}

export interface StatsResponse {
  session_id: string | null;
  data_origin: DataOrigin | null;
  packets_parsed: number;
  packets_processed: number;
  bytes_total: number;
  flows_count: number;
  alerts_count: number;
  pps: number;
  bps: number;
  protocol_mix: Record<string, number>;
  severity_distribution: Record<string, number>;
  threat_class_distribution: Record<string, number>;
  top_talkers: TopTalker[];
  timeseries: TrafficPoint[];
}

export interface MetricsSnapshot {
  session_id: string | null;
  timestamp: string;
  queue_depth: number;
  queue_maxsize: number;
  dropped_packets: number;
  backpressure_events: number;
  packets_per_sec: number;
  flows_per_sec: number;
  latency_p50_ms: number;
  latency_p95_ms: number;
  latency_p99_ms: number;
  memory_rss_mb: number;
  flows_active: number;
  flows_evicted: number;
  stage_delay_ms_last: number;
}

export interface MetricsResponse {
  current: MetricsSnapshot;
  snapshots: MetricsSnapshot[];
}

export interface WsStatsPayload {
  stats: StatsResponse;
  metrics: MetricsSnapshot;
}

export interface BenchmarkResponse {
  available: boolean;
  source: string | null;
  data: Record<string, unknown> | null;
}
