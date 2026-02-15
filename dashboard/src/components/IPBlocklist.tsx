import { useState, useEffect, useCallback } from 'react';
import { IPEntry } from '../types';

interface CreateIPForm {
  ruleId: string;
  listType: 'block' | 'allow';
  ipNetwork: string;
  reason: string;
}

const initialForm: CreateIPForm = {
  ruleId: '',
  listType: 'block',
  ipNetwork: '',
  reason: '',
};

export default function IPBlocklist() {
  const [entries, setEntries] = useState<IPEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState<CreateIPForm>(initialForm);
  const [submitting, setSubmitting] = useState(false);

  const fetchEntries = useCallback(async () => {
    try {
      const res = await fetch('/api/v1/ip-lists');
      if (!res.ok) throw new Error(`Failed to fetch IP lists: ${res.statusText}`);
      const data = await res.json();
      setEntries(Array.isArray(data) ? data : data.entries || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to fetch IP lists');
    }
  }, []);

  useEffect(() => {
    setLoading(true);
    fetchEntries().finally(() => setLoading(false));
  }, [fetchEntries]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);

    try {
      const res = await fetch('/api/v1/ip-lists', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          rule_id: form.ruleId,
          list_type: form.listType,
          ip_network: form.ipNetwork,
          reason: form.reason,
        }),
      });

      if (!res.ok) {
        const errBody = await res.text();
        throw new Error(`Failed to add IP entry: ${errBody}`);
      }

      setForm(initialForm);
      await fetchEntries();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add IP entry');
    } finally {
      setSubmitting(false);
    }
  };

  const handleRemove = async (entryId: string) => {
    if (!confirm('Are you sure you want to remove this IP entry?')) return;

    try {
      const res = await fetch(`/api/v1/ip-lists/${entryId}`, { method: 'DELETE' });
      if (!res.ok) throw new Error('Failed to remove IP entry');
      await fetchEntries();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to remove IP entry');
    }
  };

  const blockEntries = entries.filter((e) => e.list_type === 'block');
  const allowEntries = entries.filter((e) => e.list_type === 'allow');

  return (
    <div className="space-y-6">
      {error && (
        <div className="bg-red-500/10 border border-red-500/30 rounded-lg px-4 py-3 text-red-400 text-sm">
          {error}
          <button onClick={() => setError(null)} className="ml-4 underline text-xs">Dismiss</button>
        </div>
      )}

      {/* Add IP Form */}
      <div className="bg-slate-800 rounded-xl border border-slate-700 p-6">
        <h3 className="text-lg font-semibold text-slate-200 mb-4">Add IP Entry</h3>
        <form onSubmit={handleAdd} className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1">IP / CIDR</label>
              <input
                type="text"
                value={form.ipNetwork}
                onChange={(e) => setForm({ ...form, ipNetwork: e.target.value })}
                required
                className="w-full bg-slate-900 border border-slate-600 rounded-lg px-3 py-2 text-sm text-slate-100 font-mono focus:outline-none focus:ring-2 focus:ring-emerald-500"
                placeholder="192.168.1.0/24 or 10.0.0.1"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1">List Type</label>
              <select
                value={form.listType}
                onChange={(e) => setForm({ ...form, listType: e.target.value as 'block' | 'allow' })}
                className="w-full bg-slate-900 border border-slate-600 rounded-lg px-3 py-2 text-sm text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
              >
                <option value="block">Block</option>
                <option value="allow">Allow</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1">Rule ID</label>
              <input
                type="text"
                value={form.ruleId}
                onChange={(e) => setForm({ ...form, ruleId: e.target.value })}
                className="w-full bg-slate-900 border border-slate-600 rounded-lg px-3 py-2 text-sm text-slate-100 font-mono focus:outline-none focus:ring-2 focus:ring-emerald-500"
                placeholder="Associated rule ID (optional)"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1">Reason</label>
              <input
                type="text"
                value={form.reason}
                onChange={(e) => setForm({ ...form, reason: e.target.value })}
                className="w-full bg-slate-900 border border-slate-600 rounded-lg px-3 py-2 text-sm text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                placeholder="Reason for adding"
              />
            </div>
          </div>
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={submitting}
              className="px-6 py-2 bg-emerald-600 hover:bg-emerald-700 disabled:bg-slate-600 text-white text-sm font-medium rounded-lg transition-colors"
            >
              {submitting ? 'Adding...' : 'Add Entry'}
            </button>
          </div>
        </form>
      </div>

      {/* IP Lists */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {/* Block List */}
        <div className="bg-slate-800 rounded-xl border border-slate-700 p-6">
          <h3 className="text-lg font-semibold text-red-400 mb-4">
            Block List
            <span className="ml-2 text-xs text-slate-500 font-normal">({blockEntries.length} entries)</span>
          </h3>
          {loading ? (
            <div className="text-center py-8 text-slate-500 text-sm">Loading...</div>
          ) : blockEntries.length === 0 ? (
            <div className="text-center py-8 text-slate-500 text-sm">No blocked IPs.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-slate-700 text-left">
                    <th className="py-2 px-2 text-xs font-semibold text-slate-400 uppercase">IP / CIDR</th>
                    <th className="py-2 px-2 text-xs font-semibold text-slate-400 uppercase">Reason</th>
                    <th className="py-2 px-2 text-xs font-semibold text-slate-400 uppercase">Added</th>
                    <th className="py-2 px-2 text-xs font-semibold text-slate-400 uppercase" />
                  </tr>
                </thead>
                <tbody>
                  {blockEntries.map((entry) => (
                    <tr key={entry.id} className="border-b border-slate-700/50 hover:bg-slate-700/30">
                      <td className="py-2 px-2 text-red-300 font-mono">{entry.ip_network}</td>
                      <td className="py-2 px-2 text-slate-300 truncate max-w-[200px]" title={entry.reason}>{entry.reason || '-'}</td>
                      <td className="py-2 px-2 text-slate-500 text-xs">{new Date(entry.source || 'manual').toLocaleDateString()}</td>
                      <td className="py-2 px-2">
                        <button
                          onClick={() => handleRemove(entry.id)}
                          className="px-2 py-1 text-xs text-red-400 hover:text-red-300 hover:bg-red-400/10 rounded transition-colors"
                        >
                          Remove
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Allow List */}
        <div className="bg-slate-800 rounded-xl border border-slate-700 p-6">
          <h3 className="text-lg font-semibold text-emerald-400 mb-4">
            Allow List
            <span className="ml-2 text-xs text-slate-500 font-normal">({allowEntries.length} entries)</span>
          </h3>
          {loading ? (
            <div className="text-center py-8 text-slate-500 text-sm">Loading...</div>
          ) : allowEntries.length === 0 ? (
            <div className="text-center py-8 text-slate-500 text-sm">No allowed IPs.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-slate-700 text-left">
                    <th className="py-2 px-2 text-xs font-semibold text-slate-400 uppercase">IP / CIDR</th>
                    <th className="py-2 px-2 text-xs font-semibold text-slate-400 uppercase">Reason</th>
                    <th className="py-2 px-2 text-xs font-semibold text-slate-400 uppercase">Added</th>
                    <th className="py-2 px-2 text-xs font-semibold text-slate-400 uppercase" />
                  </tr>
                </thead>
                <tbody>
                  {allowEntries.map((entry) => (
                    <tr key={entry.id} className="border-b border-slate-700/50 hover:bg-slate-700/30">
                      <td className="py-2 px-2 text-emerald-300 font-mono">{entry.ip_network}</td>
                      <td className="py-2 px-2 text-slate-300 truncate max-w-[200px]" title={entry.reason}>{entry.reason || '-'}</td>
                      <td className="py-2 px-2 text-slate-500 text-xs">{new Date(entry.source || 'manual').toLocaleDateString()}</td>
                      <td className="py-2 px-2">
                        <button
                          onClick={() => handleRemove(entry.id)}
                          className="px-2 py-1 text-xs text-red-400 hover:text-red-300 hover:bg-red-400/10 rounded transition-colors"
                        >
                          Remove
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
    </div>
  );
}
