export interface SecurityEvent {
  event_id: string;
  timestamp: number;
  source_ip: string;
  target_path: string;
  method: string;
  rule_id: string;
  rule_name: string;
  action: string;
  ja4_fingerprint: string;
  latency_ms: number;
  status_code: number;
  metadata: Record<string, string>;
}

export interface MetricsSnapshot {
  timestamp: number;
  requests_per_second: number;
  blocked_per_second: number;
  avg_latency_ms: number;
  top_rules: Record<string, number>;
  top_source_ips: Record<string, number>;
  total_requests: number;
  total_blocked: number;
}

export interface WAFRule {
  id: string;
  policy_id: string;
  policy_name: string;
  name: string;
  rule_type: string;
  action: string;
  conditions: any;
  action_params: any;
  priority: number;
  score: number;
  enabled: boolean;
  active_from: string | null;
  active_until: string | null;
  tags: string[];
  created_at: string;
  updated_at: string;
}

export interface WAFPolicy {
  id: string;
  name: string;
  enabled: boolean;
  priority: number;
  version: number;
  anomaly_threshold: number;
  created_at: string;
  updated_at: string;
}

export interface IPEntry {
  id: string;
  rule_id: string;
  list_type: 'block' | 'allow';
  ip_network: string;
  reason: string;
  expires_at: string | null;
  source: string;
}
