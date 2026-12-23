import type {
  Alert,
  BenchmarkResponse,
  DataOrigin,
  HealthResponse,
  MetricsResponse,
  PaginatedAlerts,
  PaginatedFlows,
  ReplaySpeed,
  SampleInfo,
  SessionRecord,
  Severity,
  StatsResponse,
  ThreatClass,
} from "../types/umbra";

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    ...init,
    headers: {
      Accept: "application/json",
      ...(init?.headers ?? {}),
    },
  });

  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const body = (await response.json()) as { detail?: unknown };
      if (typeof body.detail === "string" && body.detail.trim()) {
        detail = body.detail;
      } else if (body.detail !== undefined) {
        detail = JSON.stringify(body.detail);
      }
    } catch {
      // Ignore non-JSON error body
    }
    throw new ApiError(response.status, detail);
  }

  return (await response.json()) as T;
}

function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const qs = new URLSearchParams();
  for (const [key, val] of Object.entries(params)) {
    if (val !== undefined && val !== null && val !== "") {
      qs.set(key, String(val));
    }
  }
  const encoded = qs.toString();
  return encoded ? `?${encoded}` : "";
}

export async function fetchHealth(signal?: AbortSignal): Promise<HealthResponse> {
  return requestJson<HealthResponse>("/api/health", { method: "GET", signal });
}

export async function fetchSamples(signal?: AbortSignal): Promise<SampleInfo[]> {
  return requestJson<SampleInfo[]>("/api/samples", { method: "GET", signal });
}

export async function fetchSessions(
  limit = 50,
  offset = 0,
  signal?: AbortSignal
): Promise<SessionRecord[]> {
  return requestJson<SessionRecord[]>(
    `/api/sessions${buildQuery({ limit, offset })}`,
    { method: "GET", signal }
  );
}

export async function fetchSession(
  sessionId: string,
  signal?: AbortSignal
): Promise<SessionRecord> {
  return requestJson<SessionRecord>(`/api/sessions/${encodeURIComponent(sessionId)}`, {
    method: "GET",
    signal,
  });
}

export async function startUploadSession(params: {
  file: File;
  dataOrigin: "REAL_CAPTURE" | "SYNTHETIC";
  speed: ReplaySpeed;
}): Promise<SessionRecord> {
  const formData = new FormData();
  formData.append("file", params.file);
  formData.append("data_origin", params.dataOrigin);
  formData.append("speed", params.speed);
  return requestJson<SessionRecord>("/api/sessions", {
    method: "POST",
    body: formData,
  });
}

export async function startSampleSession(params: {
  sampleName: string;
  speed: ReplaySpeed;
  dataOrigin?: DataOrigin;
}): Promise<SessionRecord> {
  return requestJson<SessionRecord>("/api/sessions", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      sample_name: params.sampleName,
      speed: params.speed,
      data_origin: params.dataOrigin ?? null,
    }),
  });
}

export async function replaySession(
  sessionId: string,
  speed: ReplaySpeed
): Promise<SessionRecord> {
  return requestJson<SessionRecord>(
    `/api/sessions/${encodeURIComponent(sessionId)}/replay${buildQuery({ speed })}`,
    { method: "POST" }
  );
}

export async function pauseSession(sessionId: string): Promise<SessionRecord> {
  return requestJson<SessionRecord>(
    `/api/sessions/${encodeURIComponent(sessionId)}/pause`,
    { method: "POST" }
  );
}

export async function resumeSession(sessionId: string): Promise<SessionRecord> {
  return requestJson<SessionRecord>(
    `/api/sessions/${encodeURIComponent(sessionId)}/resume`,
    { method: "POST" }
  );
}

export async function stopSession(sessionId: string): Promise<SessionRecord> {
  return requestJson<SessionRecord>(
    `/api/sessions/${encodeURIComponent(sessionId)}/stop`,
    { method: "POST" }
  );
}

export interface AlertQueryParams {
  session_id?: string;
  threat_class?: ThreatClass | "";
  severity?: Severity | "";
  min_confidence?: number;
  start_time?: string;
  end_time?: string;
  ip?: string;
  limit?: number;
  offset?: number;
}

export async function fetchAlerts(
  params: AlertQueryParams = {},
  signal?: AbortSignal
): Promise<PaginatedAlerts> {
  return requestJson<PaginatedAlerts>(
    `/api/alerts${buildQuery({ ...params })}`,
    { method: "GET", signal }
  );
}

export async function fetchAlert(alertId: string, signal?: AbortSignal): Promise<Alert> {
  return requestJson<Alert>(`/api/alerts/${encodeURIComponent(alertId)}`, {
    method: "GET",
    signal,
  });
}

export interface FlowQueryParams {
  session_id?: string;
  ip?: string;
  src_ip?: string;
  dst_ip?: string;
  protocol?: string;
  port?: number;
  reverse_seen?: boolean;
  limit?: number;
  offset?: number;
}

export async function fetchFlows(
  params: FlowQueryParams = {},
  signal?: AbortSignal
): Promise<PaginatedFlows> {
  return requestJson<PaginatedFlows>(
    `/api/flows${buildQuery({ ...params })}`,
    { method: "GET", signal }
  );
}

export async function fetchStats(
  sessionId?: string,
  signal?: AbortSignal
): Promise<StatsResponse> {
  return requestJson<StatsResponse>(
    `/api/stats${buildQuery({ session_id: sessionId })}`,
    { method: "GET", signal }
  );
}

export async function fetchMetrics(
  sessionId?: string,
  signal?: AbortSignal
): Promise<MetricsResponse> {
  return requestJson<MetricsResponse>(
    `/api/metrics${buildQuery({ session_id: sessionId })}`,
    { method: "GET", signal }
  );
}

export async function fetchBenchmark(signal?: AbortSignal): Promise<BenchmarkResponse> {
  return requestJson<BenchmarkResponse>("/api/benchmark", { method: "GET", signal });
}

export function getJsonReportUrl(sessionId: string): string {
  return `/api/reports/${encodeURIComponent(sessionId)}.json`;
}

export function getHtmlReportUrl(sessionId: string): string {
  return `/api/reports/${encodeURIComponent(sessionId)}.html`;
}
