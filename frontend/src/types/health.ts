export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  passive_only: boolean;
  timestamp: string;
  detectors_enabled: string[];
}
