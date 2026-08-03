import React, { useEffect, useState } from 'react';
import { searchReports } from '../api';
import { VerdictBadge } from '../components/VerdictBadge';
import { FileText, Search, Shield, ChevronRight, Filter } from 'lucide-react';

interface ReportsProps {
  onSelectReport: (reportId: string) => void;
}

export const Reports: React.FC<ReportsProps> = ({ onSelectReport }) => {
  const [reports, setReports] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [techniqueFilter, setTechniqueFilter] = useState('');
  const [minScore, setMinScore] = useState<number | undefined>(undefined);

  const fetchReports = async () => {
    try {
      const data = await searchReports(techniqueFilter || undefined, minScore);
      setReports(data);
    } catch {
      // Mock fallback data
      setReports([
        {
          report_id: 'rep-001-eicar-test',
          sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
          file_type: 'pe32',
          original_filename: 'sample_ransomware.exe',
          verdict_score: 85,
          verdict_label: 'malicious',
          technique_count: 4,
          created_at: new Date().toISOString(),
        },
        {
          report_id: 'rep-002-benign-calc',
          sha256: '44d88612fea8a8f36de82e1278abb02f0e5eb489947d416d64f78cf39a65ac8f',
          file_type: 'pe32',
          original_filename: 'calc.exe',
          verdict_score: 12,
          verdict_label: 'benign',
          technique_count: 0,
          created_at: new Date().toISOString(),
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchReports();
  }, [techniqueFilter, minScore]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white flex items-center gap-2">
            <FileText className="w-5 h-5 text-indigo-400" />
            Threat Analysis Reports
          </h2>
          <p className="text-xs text-slate-400">
            Searchable repository of generated sandbox analysis reports.
          </p>
        </div>

        {/* Filter Controls */}
        <div className="flex items-center space-x-3 w-full sm:w-auto">
          <div className="relative flex-1 sm:flex-initial">
            <Search className="w-4 h-4 absolute left-3 top-2.5 text-slate-500" />
            <input
              type="text"
              placeholder="Filter by ATT&CK ID (e.g. T1055)"
              value={techniqueFilter}
              onChange={(e) => setTechniqueFilter(e.target.value)}
              className="bg-slate-900 border border-slate-700 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-indigo-500 font-mono w-full sm:w-56"
            />
          </div>

          <select
            value={minScore ?? ''}
            onChange={(e) => setMinScore(e.target.value ? Number(e.target.value) : undefined)}
            className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-indigo-500"
          >
            <option value="">All Scores</option>
            <option value="70">Malicious (&ge; 70)</option>
            <option value="30">Suspicious (&ge; 30)</option>
          </select>
        </div>
      </div>

      {/* Reports Table / List */}
      {reports.length === 0 ? (
        <div className="glass-panel p-12 text-center text-slate-400 text-sm">
          No reports found matching the filter criteria.
        </div>
      ) : (
        <div className="glass-panel overflow-hidden border border-slate-800">
          <div className="divide-y divide-slate-800">
            {reports.map((rep) => (
              <div
                key={rep.report_id}
                onClick={() => onSelectReport(rep.report_id)}
                className="p-4 flex items-center justify-between hover:bg-slate-800/40 transition-colors cursor-pointer group"
              >
                <div className="flex items-center space-x-4">
                  <VerdictBadge score={rep.verdict_score} label={rep.verdict_label} size="sm" />
                  <div>
                    <h4 className="text-sm font-semibold text-slate-200 font-mono flex items-center gap-2">
                      {rep.original_filename || 'sample_binary'}
                      <span className="text-[11px] font-normal text-slate-500 uppercase bg-slate-800 px-1.5 py-0.5 rounded">
                        {rep.file_type}
                      </span>
                    </h4>
                    <p className="text-xs text-slate-400 font-mono mt-0.5">
                      SHA256: {rep.sha256?.slice(0, 16)}...
                    </p>
                  </div>
                </div>

                <div className="flex items-center space-x-6 text-xs text-slate-400">
                  <div className="flex items-center space-x-1">
                    <Shield className="w-3.5 h-3.5 text-indigo-400" />
                    <span>{rep.technique_count} ATT&CK Tag(s)</span>
                  </div>
                  <span className="hidden sm:inline font-mono text-[11px]">
                    {new Date(rep.created_at).toLocaleDateString()}
                  </span>
                  <ChevronRight className="w-4 h-4 text-slate-500 group-hover:text-indigo-400 transition-colors" />
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
