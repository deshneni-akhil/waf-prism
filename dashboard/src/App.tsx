import { useState, useCallback, useEffect, useRef } from 'react';
import { SecurityEvent, MetricsSnapshot } from './types';
import { useWebSocket } from './hooks/useWebSocket';
import TrafficChart from './components/TrafficChart';
import EventFeed from './components/EventFeed';
import MetricsPanel from './components/MetricsPanel';
import RuleManager from './components/RuleManager';
import IPBlocklist from './components/IPBlocklist';

type Page = 'dashboard' | 'rules' | 'iplists';

const NAV_ITEMS: { key: Page; label: string; icon: string }[] = [
  { key: 'dashboard', label: 'Dashboard', icon: 'M3 12l2-2m0 0l7-7 7 7M5 10v10a1 1 0 001 1h3m10-11l2 2m-2-2v10a1 1 0 01-1 1h-3m-4 0a1 1 0 01-1-1v-4a1 1 0 011-1h2a1 1 0 011 1v4a1 1 0 01-1 1' },
  { key: 'rules', label: 'Rules', icon: 'M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2m-6 9l2 2 4-4' },
  { key: 'iplists', label: 'IP Lists', icon: 'M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z' },
];

const MAX_EVENTS = 1000;
const MAX_METRICS_HISTORY = 300;

function App() {
  const [page, setPage] = useState<Page>('dashboard');
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [metricsHistory, setMetricsHistory] = useState<MetricsSnapshot[]>([]);
  const [latestMetrics, setLatestMetrics] = useState<MetricsSnapshot | null>(null);
  const eventsRef = useRef(events);
  eventsRef.current = events;
  const metricsRef = useRef(metricsHistory);
  metricsRef.current = metricsHistory;

  const wsProtocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsHost = window.location.host;

  const eventsWs = useWebSocket<SecurityEvent>(`${wsProtocol}//${wsHost}/ws/events`);
  const metricsWs = useWebSocket<MetricsSnapshot>(`${wsProtocol}//${wsHost}/ws/metrics`);

  useEffect(() => {
    if (eventsWs.lastMessage) {
      const updated = [eventsWs.lastMessage, ...eventsRef.current].slice(0, MAX_EVENTS);
      setEvents(updated);
    }
  }, [eventsWs.lastMessage]);

  useEffect(() => {
    if (metricsWs.lastMessage) {
      setLatestMetrics(metricsWs.lastMessage);
      const updated = [...metricsRef.current, metricsWs.lastMessage].slice(-MAX_METRICS_HISTORY);
      setMetricsHistory(updated);
    }
  }, [metricsWs.lastMessage]);

  const connectionColor = useCallback((status: string) => {
    switch (status) {
      case 'connected': return 'bg-emerald-500';
      case 'connecting': return 'bg-yellow-500';
      default: return 'bg-red-500';
    }
  }, []);

  return (
    <div className="flex h-screen bg-slate-900 text-slate-100">
      {/* Sidebar */}
      <aside className="w-64 bg-slate-800 border-r border-slate-700 flex flex-col">
        <div className="p-6 border-b border-slate-700">
          <h1 className="text-xl font-bold text-emerald-400 tracking-tight">WAF Prism</h1>
          <p className="text-xs text-slate-400 mt-1">Web Application Firewall</p>
        </div>
        <nav className="flex-1 p-4 space-y-1">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.key}
              onClick={() => setPage(item.key)}
              className={`w-full flex items-center gap-3 px-4 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                page === item.key
                  ? 'bg-slate-700 text-emerald-400'
                  : 'text-slate-300 hover:bg-slate-700/50 hover:text-slate-100'
              }`}
            >
              <svg className="w-5 h-5 flex-shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                <path strokeLinecap="round" strokeLinejoin="round" d={item.icon} />
              </svg>
              {item.label}
            </button>
          ))}
        </nav>
        <div className="p-4 border-t border-slate-700">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <span className={`w-2 h-2 rounded-full ${connectionColor(eventsWs.connectionStatus)}`} />
            Events: {eventsWs.connectionStatus}
          </div>
          <div className="flex items-center gap-2 text-xs text-slate-400 mt-1">
            <span className={`w-2 h-2 rounded-full ${connectionColor(metricsWs.connectionStatus)}`} />
            Metrics: {metricsWs.connectionStatus}
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 overflow-auto">
        {page === 'dashboard' && (
          <div className="p-6 space-y-6">
            <h2 className="text-2xl font-bold text-slate-100">Dashboard</h2>
            <MetricsPanel metrics={latestMetrics} />
            <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
              <div className="bg-slate-800 rounded-xl border border-slate-700 p-4">
                <h3 className="text-sm font-semibold text-slate-300 mb-4">Traffic Overview</h3>
                <TrafficChart metricsHistory={metricsHistory} />
              </div>
              <div className="bg-slate-800 rounded-xl border border-slate-700 p-4">
                <h3 className="text-sm font-semibold text-slate-300 mb-4">
                  Live Event Feed
                  <span className="ml-2 text-xs text-slate-500">({events.length} events)</span>
                </h3>
                <EventFeed events={events} />
              </div>
            </div>
          </div>
        )}
        {page === 'rules' && (
          <div className="p-6 space-y-6">
            <h2 className="text-2xl font-bold text-slate-100">Rule Management</h2>
            <RuleManager />
          </div>
        )}
        {page === 'iplists' && (
          <div className="p-6 space-y-6">
            <h2 className="text-2xl font-bold text-slate-100">IP Lists</h2>
            <IPBlocklist />
          </div>
        )}
      </main>
    </div>
  );
}

export default App;
