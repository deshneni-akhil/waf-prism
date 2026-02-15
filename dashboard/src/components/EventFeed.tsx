import { memo } from 'react';
import { FixedSizeList as List, ListChildComponentProps } from 'react-window';
import { SecurityEvent } from '../types';

interface EventFeedProps {
  events: SecurityEvent[];
}

const ACTION_COLORS: Record<string, string> = {
  block: 'text-red-400 bg-red-400/10 border-red-400/30',
  rate_limit: 'text-yellow-400 bg-yellow-400/10 border-yellow-400/30',
  allow: 'text-emerald-400 bg-emerald-400/10 border-emerald-400/30',
};

const ACTION_DOT_COLORS: Record<string, string> = {
  block: 'bg-red-400',
  rate_limit: 'bg-yellow-400',
  allow: 'bg-emerald-400',
};

function formatTimestamp(ts: number): string {
  try {
    const date = new Date(ts);
    return date.toLocaleTimeString('en-US', {
      hour12: false,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return String(ts);
  }
}

interface EventRowData {
  events: SecurityEvent[];
}

const EventRow = memo(function EventRow({ index, style, data }: ListChildComponentProps<EventRowData>) {
  const event = data.events[index];
  if (!event) return null;

  const actionClass = ACTION_COLORS[event.action] || 'text-slate-400 bg-slate-400/10 border-slate-400/30';
  const dotClass = ACTION_DOT_COLORS[event.action] || 'bg-slate-400';

  return (
    <div
      style={style}
      className="flex items-center gap-3 px-3 py-1 border-b border-slate-700/50 hover:bg-slate-700/30 transition-colors text-xs"
    >
      <span className={`w-2 h-2 rounded-full flex-shrink-0 ${dotClass}`} />
      <span className="text-slate-500 w-16 flex-shrink-0 font-mono">
        {formatTimestamp(event.timestamp)}
      </span>
      <span className="text-slate-300 w-28 flex-shrink-0 font-mono truncate" title={event.source_ip}>
        {event.source_ip}
      </span>
      <span className="text-slate-200 w-12 flex-shrink-0 font-mono uppercase">
        {event.method}
      </span>
      <span className="text-slate-300 flex-1 truncate font-mono" title={event.target_path}>
        {event.target_path}
      </span>
      <span className="text-slate-400 w-32 flex-shrink-0 truncate" title={event.rule_name}>
        {event.rule_name || '-'}
      </span>
      <span className={`px-2 py-0.5 rounded border text-[10px] font-semibold uppercase flex-shrink-0 ${actionClass}`}>
        {event.action}
      </span>
      {event.ja4_fingerprint && (
        <span className="text-slate-500 w-20 flex-shrink-0 font-mono truncate text-[10px]" title={event.ja4_fingerprint}>
          {event.ja4_fingerprint}
        </span>
      )}
    </div>
  );
});

export default function EventFeed({ events }: EventFeedProps) {
  if (events.length === 0) {
    return (
      <div className="flex items-center justify-center h-64 text-slate-500 text-sm">
        No events received yet...
      </div>
    );
  }

  const itemData: EventRowData = { events };

  return (
    <List
      height={400}
      itemCount={events.length}
      itemSize={36}
      width="100%"
      itemData={itemData}
      overscanCount={10}
    >
      {EventRow}
    </List>
  );
}
