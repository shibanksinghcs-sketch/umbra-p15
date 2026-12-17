import { useEffect, useState } from "react";
import { fetchHealth } from "../api/client";
import type { HealthResponse } from "../types/health";

export interface UseHealthResult {
  health: HealthResponse | null;
  loading: boolean;
  error: string | null;
  refresh: () => void;
}

export function useHealth(): UseHealthResult {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState<number>(0);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);

    fetchHealth(controller.signal)
      .then((data) => {
        setHealth(data);
        setError(null);
      })
      .catch((err: unknown) => {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        setHealth(null);
        setError(err instanceof Error ? err.message : "Backend unreachable");
      })
      .finally(() => {
        setLoading(false);
      });

    return () => controller.abort();
  }, [tick]);

  return {
    health,
    loading,
    error,
    refresh: () => setTick((n) => n + 1),
  };
}
