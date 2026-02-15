import { useState, useEffect, useCallback } from 'react';

const PROMETHEUS_URL = 'http://localhost:9090';

interface PrometheusInstantResult {
  metric: Record<string, string>;
  value: [number, string];
}

interface PrometheusRangeResult {
  metric: Record<string, string>;
  values: [number, string][];
}

interface UseQueryReturn<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  refetch: () => void;
}

export function useInstantQuery(query: string): UseQueryReturn<PrometheusInstantResult[]> {
  const [data, setData] = useState<PrometheusInstantResult[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const fetchData = useCallback(async () => {
    if (!query) return;
    setLoading(true);
    setError(null);

    try {
      const params = new URLSearchParams({ query });
      const response = await fetch(`${PROMETHEUS_URL}/api/v1/query?${params}`);
      if (!response.ok) {
        throw new Error(`Prometheus query failed: ${response.statusText}`);
      }
      const json = await response.json();
      if (json.status !== 'success') {
        throw new Error(json.error || 'Prometheus query failed');
      }
      setData(json.data.result as PrometheusInstantResult[]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unknown error');
      setData(null);
    } finally {
      setLoading(false);
    }
  }, [query]);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  return { data, loading, error, refetch: fetchData };
}

export function useRangeQuery(
  query: string,
  duration: string = '5m',
  step: string = '15s'
): UseQueryReturn<PrometheusRangeResult[]> {
  const [data, setData] = useState<PrometheusRangeResult[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const fetchData = useCallback(async () => {
    if (!query) return;
    setLoading(true);
    setError(null);

    try {
      const end = Math.floor(Date.now() / 1000);
      const durationSeconds = parseDuration(duration);
      const start = end - durationSeconds;

      const params = new URLSearchParams({
        query,
        start: start.toString(),
        end: end.toString(),
        step,
      });

      const response = await fetch(`${PROMETHEUS_URL}/api/v1/query_range?${params}`);
      if (!response.ok) {
        throw new Error(`Prometheus range query failed: ${response.statusText}`);
      }
      const json = await response.json();
      if (json.status !== 'success') {
        throw new Error(json.error || 'Prometheus range query failed');
      }
      setData(json.data.result as PrometheusRangeResult[]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unknown error');
      setData(null);
    } finally {
      setLoading(false);
    }
  }, [query, duration, step]);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  return { data, loading, error, refetch: fetchData };
}

function parseDuration(duration: string): number {
  const match = duration.match(/^(\d+)([smhd])$/);
  if (!match) return 300; // default 5 minutes

  const value = parseInt(match[1], 10);
  switch (match[2]) {
    case 's': return value;
    case 'm': return value * 60;
    case 'h': return value * 3600;
    case 'd': return value * 86400;
    default: return 300;
  }
}
