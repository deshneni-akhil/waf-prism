import { useState, useEffect, useCallback } from 'react';
import { WAFRule, WAFPolicy } from '../types';

const RULE_TYPES = ['ip_blocklist', 'ip_allowlist', 'rate_limit', 'header_inspection', 'path_inspection', 'query_inspection', 'body_inspection', 'fingerprint', 'composite'];
const RULE_ACTIONS = ['block', 'allow', 'rate_limit', 'log'];

interface CreateRuleForm {
  name: string;
  policyId: string;
  ruleType: string;
  action: string;
  conditions: string;
  priority: number;
}

const initialForm: CreateRuleForm = {
  name: '',
  policyId: '',
  ruleType: 'path_match',
  action: 'block',
  conditions: '[]',
  priority: 100,
};

export default function RuleManager() {
  const [rules, setRules] = useState<WAFRule[]>([]);
  const [policies, setPolicies] = useState<WAFPolicy[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [form, setForm] = useState<CreateRuleForm>(initialForm);
  const [submitting, setSubmitting] = useState(false);

  const fetchRules = useCallback(async () => {
    try {
      const res = await fetch('/api/v1/rules');
      if (!res.ok) throw new Error(`Failed to fetch rules: ${res.statusText}`);
      const data = await res.json();
      setRules(Array.isArray(data) ? data : data.rules || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to fetch rules');
    }
  }, []);

  const fetchPolicies = useCallback(async () => {
    try {
      const res = await fetch('/api/v1/policies');
      if (!res.ok) throw new Error(`Failed to fetch policies: ${res.statusText}`);
      const data = await res.json();
      setPolicies(Array.isArray(data) ? data : data.policies || []);
    } catch {
      // Policies may not be available yet
    }
  }, []);

  useEffect(() => {
    setLoading(true);
    Promise.all([fetchRules(), fetchPolicies()]).finally(() => setLoading(false));
  }, [fetchRules, fetchPolicies]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);

    try {
      let parsedConditions;
      try {
        parsedConditions = JSON.parse(form.conditions);
      } catch {
        throw new Error('Invalid JSON in conditions field');
      }

      const res = await fetch('/api/v1/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: form.name,
          policy_id: form.policyId,
          rule_type: form.ruleType,
          action: form.action,
          conditions: parsedConditions,
          priority: form.priority,
          enabled: true,
        }),
      });

      if (!res.ok) {
        const errBody = await res.text();
        throw new Error(`Failed to create rule: ${errBody}`);
      }

      setForm(initialForm);
      setShowForm(false);
      await fetchRules();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create rule');
    } finally {
      setSubmitting(false);
    }
  };

  const handleToggle = async (rule: WAFRule) => {
    try {
      const res = await fetch(`/api/v1/rules/${rule.id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...rule, enabled: !rule.enabled }),
      });
      if (!res.ok) throw new Error('Failed to update rule');
      await fetchRules();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to toggle rule');
    }
  };

  const handleDelete = async (ruleId: string) => {
    if (!confirm('Are you sure you want to delete this rule?')) return;

    try {
      const res = await fetch(`/api/v1/rules/${ruleId}`, { method: 'DELETE' });
      if (!res.ok) throw new Error('Failed to delete rule');
      await fetchRules();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete rule');
    }
  };

  return (
    <div className="space-y-6">
      {error && (
        <div className="bg-red-500/10 border border-red-500/30 rounded-lg px-4 py-3 text-red-400 text-sm">
          {error}
          <button onClick={() => setError(null)} className="ml-4 underline text-xs">Dismiss</button>
        </div>
      )}

      {/* Create Rule Button / Form */}
      <div className="bg-slate-800 rounded-xl border border-slate-700 p-6">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-lg font-semibold text-slate-200">WAF Rules</h3>
          <button
            onClick={() => setShowForm(!showForm)}
            className="px-4 py-2 bg-emerald-600 hover:bg-emerald-700 text-white text-sm font-medium rounded-lg transition-colors"
          >
            {showForm ? 'Cancel' : '+ Create Rule'}
          </button>
        </div>

        {showForm && (
          <form onSubmit={handleCreate} className="mb-6 p-4 bg-slate-700/50 rounded-lg space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1">Name</label>
                <input
                  type="text"
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  required
                  className="w-full bg-slate-800 border border-slate-600 rounded-lg px-3 py-2 text-sm text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                  placeholder="Rule name"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1">Policy</label>
                <select
                  value={form.policyId}
                  onChange={(e) => setForm({ ...form, policyId: e.target.value })}
                  className="w-full bg-slate-800 border border-slate-600 rounded-lg px-3 py-2 text-sm text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                >
                  <option value="">-- Select Policy --</option>
                  {policies.map((p) => (
                    <option key={p.id} value={p.id}>{p.name}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1">Rule Type</label>
                <select
                  value={form.ruleType}
                  onChange={(e) => setForm({ ...form, ruleType: e.target.value })}
                  className="w-full bg-slate-800 border border-slate-600 rounded-lg px-3 py-2 text-sm text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                >
                  {RULE_TYPES.map((t) => (
                    <option key={t} value={t}>{t}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1">Action</label>
                <select
                  value={form.action}
                  onChange={(e) => setForm({ ...form, action: e.target.value })}
                  className="w-full bg-slate-800 border border-slate-600 rounded-lg px-3 py-2 text-sm text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                >
                  {RULE_ACTIONS.map((a) => (
                    <option key={a} value={a}>{a}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1">Priority</label>
                <input
                  type="number"
                  value={form.priority}
                  onChange={(e) => setForm({ ...form, priority: parseInt(e.target.value, 10) || 0 })}
                  className="w-full bg-slate-800 border border-slate-600 rounded-lg px-3 py-2 text-sm text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                  min={0}
                  max={10000}
                />
              </div>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1">Conditions (JSON array)</label>
              <textarea
                value={form.conditions}
                onChange={(e) => setForm({ ...form, conditions: e.target.value })}
                rows={4}
                className="w-full bg-slate-800 border border-slate-600 rounded-lg px-3 py-2 text-sm text-slate-100 font-mono focus:outline-none focus:ring-2 focus:ring-emerald-500"
                placeholder='[{"field": "path", "operator": "contains", "value": "/admin"}]'
              />
            </div>
            <div className="flex justify-end">
              <button
                type="submit"
                disabled={submitting}
                className="px-6 py-2 bg-emerald-600 hover:bg-emerald-700 disabled:bg-slate-600 text-white text-sm font-medium rounded-lg transition-colors"
              >
                {submitting ? 'Creating...' : 'Create Rule'}
              </button>
            </div>
          </form>
        )}

        {/* Rules Table */}
        {loading ? (
          <div className="text-center py-8 text-slate-500 text-sm">Loading rules...</div>
        ) : rules.length === 0 ? (
          <div className="text-center py-8 text-slate-500 text-sm">No rules configured yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-700 text-left">
                  <th className="py-3 px-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Name</th>
                  <th className="py-3 px-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Type</th>
                  <th className="py-3 px-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Action</th>
                  <th className="py-3 px-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Priority</th>
                  <th className="py-3 px-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Enabled</th>
                  <th className="py-3 px-3 text-xs font-semibold text-slate-400 uppercase tracking-wider">Actions</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((rule) => (
                  <tr key={rule.id} className="border-b border-slate-700/50 hover:bg-slate-700/30 transition-colors">
                    <td className="py-3 px-3 text-slate-200 font-medium">{rule.name}</td>
                    <td className="py-3 px-3">
                      <span className="px-2 py-0.5 bg-slate-700 rounded text-xs text-slate-300">{rule.rule_type}</span>
                    </td>
                    <td className="py-3 px-3">
                      <span className={`px-2 py-0.5 rounded text-xs font-semibold uppercase ${
                        rule.action === 'block' ? 'text-red-400 bg-red-400/10' :
                        rule.action === 'allow' ? 'text-emerald-400 bg-emerald-400/10' :
                        rule.action === 'rate_limit' ? 'text-yellow-400 bg-yellow-400/10' :
                        'text-slate-400 bg-slate-400/10'
                      }`}>
                        {rule.action}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-slate-300 font-mono">{rule.priority}</td>
                    <td className="py-3 px-3">
                      <button
                        onClick={() => handleToggle(rule)}
                        className={`relative inline-flex h-5 w-9 items-center rounded-full transition-colors ${
                          rule.enabled ? 'bg-emerald-600' : 'bg-slate-600'
                        }`}
                      >
                        <span
                          className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                            rule.enabled ? 'translate-x-4' : 'translate-x-1'
                          }`}
                        />
                      </button>
                    </td>
                    <td className="py-3 px-3">
                      <button
                        onClick={() => handleDelete(rule.id)}
                        className="px-2 py-1 text-xs text-red-400 hover:text-red-300 hover:bg-red-400/10 rounded transition-colors"
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
