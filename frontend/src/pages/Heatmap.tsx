import React, { useEffect, useState } from 'react';
import { HeatmapData } from '../types';
import { getHeatmap } from '../api';
import { Shield, Activity, BarChart2 } from 'lucide-react';

export const Heatmap: React.FC = () => {
  const [heatmap, setHeatmap] = useState<HeatmapData | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchHeatmapData();
  }, []);

  const fetchHeatmapData = async () => {
    try {
      const data = await getHeatmap();
      setHeatmap(data);
    } catch {
      // Mock fallback data
      setHeatmap({
        total_reports: 12,
        techniques: [
          {
            technique_id: 'T1055',
            technique_name: 'Process Injection',
            total_count: 8,
            by_confidence: { high: 6, medium: 2, low: 0 },
          },
          {
            technique_id: 'T1547.001',
            technique_name: 'Boot Autostart: Registry Run Keys',
            total_count: 6,
            by_confidence: { high: 5, medium: 1, low: 0 },
          },
          {
            technique_id: 'T1003.001',
            technique_name: 'OS Credential Dumping: LSASS Memory',
            total_count: 5,
            by_confidence: { high: 4, medium: 1, low: 0 },
          },
          {
            technique_id: 'T1071',
            technique_name: 'Application Layer Protocol (C2)',
            total_count: 7,
            by_confidence: { high: 2, medium: 4, low: 1 },
          },
          {
            technique_id: 'T1204',
            technique_name: 'User Execution',
            total_count: 4,
            by_confidence: { high: 3, medium: 1, low: 0 },
          },
          {
            technique_id: 'T1070.004',
            technique_name: 'Indicator Removal: File Deletion',
            total_count: 3,
            by_confidence: { high: 1, medium: 2, low: 0 },
          },
        ],
      });
    } finally {
      setLoading(false);
    }
  };

  const getMaxCount = () => {
    if (!heatmap || heatmap.techniques.length === 0) return 1;
    return Math.max(...heatmap.techniques.map((t) => t.total_count));
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white flex items-center gap-2">
          <Shield className="w-5 h-5 text-indigo-400" />
          Aggregate MITRE ATT&CK Technique Heatmap
        </h2>
        <p className="text-xs text-slate-400">
          Distribution of observed threat adversary techniques across all detonated samples ({heatmap?.total_reports || 0} total reports).
        </p>
      </div>

      {heatmap?.techniques.length === 0 ? (
        <div className="glass-panel p-12 text-center text-slate-400 text-sm">
          No ATT&CK technique data available yet.
        </div>
      ) : (
        <div className="glass-panel p-6 space-y-4 border border-slate-800">
          <div className="space-y-4">
            {heatmap?.techniques.map((tech) => {
              const maxCount = getMaxCount();
              const percent = Math.round((tech.total_count / maxCount) * 100);

              return (
                <div key={tech.technique_id} className="space-y-1.5 font-mono text-xs">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-2">
                      <span className="font-bold text-indigo-400 bg-indigo-500/10 px-2 py-0.5 rounded border border-indigo-500/20">
                        {tech.technique_id}
                      </span>
                      <span className="text-slate-200 font-semibold">{tech.technique_name}</span>
                    </div>

                    <div className="flex items-center space-x-3 text-slate-400">
                      <span className="text-red-400">{tech.by_confidence.high} High</span>
                      <span className="text-amber-400">{tech.by_confidence.medium} Med</span>
                      <span className="text-slate-200 font-bold">{tech.total_count} hit(s)</span>
                    </div>
                  </div>

                  {/* Heatbar */}
                  <div className="w-full h-3 bg-slate-900 rounded-full overflow-hidden border border-slate-800">
                    <div
                      className="h-full bg-gradient-to-r from-indigo-600 via-amber-500 to-red-500 rounded-full transition-all duration-500"
                      style={{ width: `${percent}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
};
