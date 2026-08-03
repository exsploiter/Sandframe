import React from 'react';
import { IOCs } from '../types';
import { Globe, Server, FileCode, Copy, Check } from 'lucide-react';

interface IOCTableProps {
  iocs: IOCs;
}

export const IOCTable: React.FC<IOCTableProps> = ({ iocs }) => {
  const [copiedItem, setCopiedItem] = React.useState<string | null>(null);

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedItem(text);
    setTimeout(() => setCopiedItem(null), 2000);
  };

  const renderSection = (title: string, icon: React.ReactNode, items: string[]) => {
    if (!items || items.length === 0) return null;

    return (
      <div className="space-y-2">
        <h4 className="text-xs font-semibold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
          {icon}
          {title} ({items.length})
        </h4>
        <div className="bg-slate-900/60 rounded-xl border border-slate-800 divide-y divide-slate-800/60 overflow-hidden font-mono text-xs">
          {items.map((item, idx) => (
            <div
              key={idx}
              className="p-2.5 flex items-center justify-between hover:bg-slate-800/40 transition-colors group"
            >
              <span className="text-slate-200 break-all select-all">{item}</span>
              <button
                onClick={() => copyToClipboard(item)}
                className="p-1 text-slate-500 hover:text-indigo-400 opacity-0 group-hover:opacity-100 transition-opacity"
                title="Copy IOC"
              >
                {copiedItem === item ? (
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
              </button>
            </div>
          ))}
        </div>
      </div>
    );
  };

  const totalIocs =
    (iocs.domains?.length || 0) +
    (iocs.ips?.length || 0) +
    (iocs.urls?.length || 0) +
    (iocs.dropped_file_hashes?.length || 0);

  if (totalIocs === 0) {
    return (
      <div className="glass-panel p-8 text-center text-slate-400 text-sm">
        No concrete Indicators of Compromise (IOCs) extracted for this sample.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {renderSection('Contacted Domains', <Globe className="w-4 h-4 text-sky-400" />, iocs.domains)}
      {renderSection('IP Addresses', <Server className="w-4 h-4 text-indigo-400" />, iocs.ips)}
      {renderSection('Downloaded / Callback URLs', <Globe className="w-4 h-4 text-amber-400" />, iocs.urls)}
      {renderSection(
        'Dropped Files / Artifact Hashes',
        <FileCode className="w-4 h-4 text-emerald-400" />,
        iocs.dropped_file_hashes
      )}
    </div>
  );
};
