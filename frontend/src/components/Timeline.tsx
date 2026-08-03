import React, { useState } from 'react';
import { NormalizedEvent } from '../types';
import { Activity, Terminal, FileText, Globe, Key, ShieldAlert } from 'lucide-react';

interface TimelineProps {
  events: NormalizedEvent[];
}

export const Timeline: React.FC<TimelineProps> = ({ events }) => {
  const [filterType, setFilterType] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');

  const getEventIcon = (type: string) => {
    switch (type) {
      case 'process_create':
      case 'process_exit':
        return <Terminal className="w-4 h-4 text-indigo-400" />;
      case 'file_write':
      case 'file_delete':
        return <FileText className="w-4 h-4 text-emerald-400" />;
      case 'network_connect':
        return <Globe className="w-4 h-4 text-sky-400" />;
      case 'registry_set':
        return <Key className="w-4 h-4 text-amber-400" />;
      default:
        return <Activity className="w-4 h-4 text-slate-400" />;
    }
  };

  const filteredEvents = events.filter((evt) => {
    if (filterType !== 'all' && evt.event_type !== filterType) return false;
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      const proc = evt.process?.name?.toLowerCase() || '';
      const cmd = evt.process?.command_line?.toLowerCase() || '';
      const detail = JSON.stringify(evt.detail).toLowerCase();
      return proc.includes(q) || cmd.includes(q) || detail.includes(q);
    }
    return true;
  });

  return (
    <div className="space-y-4">
      {/* Controls */}
      <div className="flex flex-col sm:flex-row items-center justify-between gap-3">
        <div className="flex items-center space-x-2 w-full sm:w-auto">
          <input
            type="text"
            placeholder="Search timeline events..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-indigo-500 w-full sm:w-64"
          />
        </div>

        <div className="flex items-center space-x-1.5 overflow-x-auto w-full sm:w-auto pb-1 sm:pb-0">
          {['all', 'process_create', 'network_connect', 'file_write', 'registry_set'].map((type) => (
            <button
              key={type}
              onClick={() => setFilterType(type)}
              className={`px-2.5 py-1 text-xs rounded-lg font-medium transition-all capitalize whitespace-nowrap ${
                filterType === type
                  ? 'bg-indigo-500 text-white shadow-lg shadow-indigo-500/25'
                  : 'bg-slate-800 text-slate-400 hover:text-slate-200 hover:bg-slate-700'
              }`}
            >
              {type.replace('_', ' ')}
            </button>
          ))}
        </div>
      </div>

      {/* Timeline Stream */}
      <div className="glass-panel p-4 space-y-3 max-h-[600px] overflow-y-auto">
        {filteredEvents.length === 0 ? (
          <div className="text-center py-8 text-slate-500 text-xs font-mono">
            No events match the current filter criteria.
          </div>
        ) : (
          filteredEvents.map((evt, idx) => (
            <div
              key={evt.event_id || idx}
              className="flex items-start space-x-3 p-3 bg-slate-900/60 rounded-lg border border-slate-800 hover:border-slate-700 transition-all font-mono text-xs"
            >
              <div className="p-2 bg-slate-800/80 rounded-md shrink-0 mt-0.5 border border-slate-700/50">
                {getEventIcon(evt.event_type)}
              </div>

              <div className="flex-1 min-w-0 space-y-1">
                <div className="flex items-center justify-between">
                  <div className="flex items-center space-x-2">
                    <span className="font-semibold text-slate-200 capitalize">
                      {evt.event_type.replace('_', ' ')}
                    </span>
                    {evt.process?.name && (
                      <span className="bg-indigo-500/10 text-indigo-300 px-1.5 py-0.5 rounded border border-indigo-500/20">
                        {evt.process.name} (PID {evt.process.pid})
                      </span>
                    )}
                  </div>
                  <span className="text-[11px] text-slate-500 shrink-0">
                    {evt.timestamp ? new Date(evt.timestamp).toLocaleTimeString() : ''}
                  </span>
                </div>

                {evt.process?.command_line && (
                  <p className="text-slate-300 text-[11px] break-all bg-slate-950/50 p-1.5 rounded border border-slate-800">
                    $ {evt.process.command_line}
                  </p>
                )}

                {Object.keys(evt.detail || {}).length > 0 && (
                  <div className="text-[11px] text-slate-400 space-x-2 break-all">
                    {Object.entries(evt.detail).map(([k, v]) => (
                      <span key={k} className="inline-block bg-slate-800/40 px-1.5 py-0.5 rounded">
                        <span className="text-slate-500">{k}:</span> {String(v)}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
};
