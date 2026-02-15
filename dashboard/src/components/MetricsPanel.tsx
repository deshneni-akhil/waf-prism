import { MetricsSnapshot } from '../types';

interface MetricsPanelProps {
  metrics: MetricsSnapshot | null;
}

interface KpiCardProps {
  label: string;
  value: string;
  subtitle?: string;
  accentColor: string;
}

function KpiCard({ label, value, subtitle, accentColor }: KpiCardProps) {
  return (
    <div className="bg-slate-800 rounded-xl border border-slate-700 p-5">
      <p className="text-xs font-medium text-slate-400 uppercase tracking-wider">{label}</p>
      <p className={`text-3xl font-bold mt-2 ${accentColor}`}>{value}</p>
      {subtitle && (
        <p className="text-xs text-slate-500 mt-1">{subtitle}</p>
      )}
    </div>
  );
}

function formatNumber(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return n.toFixed(0);
}

function getTopRule(topRules: Record<string, number> | null | undefined): { name: string; count: number } | null {
  if (!topRules || typeof topRules !== 'object') return null;
  let maxName = '';
  let maxCount = 0;
  for (const [name, count] of Object.entries(topRules)) {
    if (count > maxCount) {
      maxName = name;
      maxCount = count;
    }
  }
  return maxCount > 0 ? { name: maxName, count: maxCount } : null;
}

export default function MetricsPanel({ metrics }: MetricsPanelProps) {
  if (!metrics) {
    return (
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {[1, 2, 3, 4].map((i) => (
          <div key={i} className="bg-slate-800 rounded-xl border border-slate-700 p-5 animate-pulse">
            <div className="h-3 bg-slate-700 rounded w-24 mb-3" />
            <div className="h-8 bg-slate-700 rounded w-20" />
          </div>
        ))}
      </div>
    );
  }

  const totalReq = metrics.total_requests || 0;
  const totalBlocked = metrics.total_blocked || 0;
  const rps = metrics.requests_per_second || 0;
  const bps = metrics.blocked_per_second || 0;
  const latency = metrics.avg_latency_ms || 0;

  const blockedPct = totalReq > 0 ? ((totalBlocked / totalReq) * 100).toFixed(1) : '0.0';
  const topRule = getTopRule(metrics.top_rules);

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      <KpiCard
        label="Total Requests"
        value={formatNumber(totalReq)}
        subtitle={`${rps.toFixed(1)} req/s`}
        accentColor="text-emerald-400"
      />
      <KpiCard
        label="Blocked Requests"
        value={formatNumber(totalBlocked)}
        subtitle={`${blockedPct}% of total | ${bps.toFixed(1)} blocked/s`}
        accentColor="text-red-400"
      />
      <KpiCard
        label="Avg Latency"
        value={`${latency.toFixed(1)}ms`}
        subtitle="Request processing time"
        accentColor="text-sky-400"
      />
      <KpiCard
        label="Top Triggered Rule"
        value={topRule ? topRule.name : 'N/A'}
        subtitle={topRule ? `${topRule.count} hits` : 'No rules triggered'}
        accentColor="text-amber-400"
      />
    </div>
  );
}
