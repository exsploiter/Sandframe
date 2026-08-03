import React from 'react';
import { AttckTechnique } from '../types';
import { Shield, ChevronRight } from 'lucide-react';

interface AttackMatrixProps {
  techniques: AttckTechnique[];
}

// Standard MITRE ATT&CK Tactic Categories for visual matrix grouping
const TACTIC_GROUPS: Record<string, string[]> = {
  'Execution': ['T1204', 'T1059'],
  'Persistence': ['T1547.001', 'T1053.003'],
  'Defense Evasion': ['T1070.004'],
  'Credential Access': ['T1003.001'],
  'Privilege Escalation': ['T1055'],
  'Command and Control': ['T1071'],
};

export const AttackMatrix: React.FC<AttackMatrixProps> = ({ techniques }) => {
  const getConfidenceBadge = (confidence: string) => {
    switch (confidence) {
      case 'high':
        return 'bg-red-500/20 text-red-300 border-red-500/30';
      case 'medium':
        return 'bg-amber-500/20 text-amber-300 border-amber-500/30';
      default:
        return 'bg-slate-700/40 text-slate-300 border-slate-600/40';
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h3 className="text-base font-semibold text-slate-200 flex items-center gap-2">
          <Shield className="w-5 h-5 text-indigo-400" />
          MITRE ATT&CK Matrix Mapping ({techniques.length})
        </h3>
      </div>

      {techniques.length === 0 ? (
        <div className="glass-panel p-8 text-center text-slate-400 text-sm">
          No MITRE ATT&CK techniques flagged for this sample.
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {techniques.map((tech) => (
            <div
              key={tech.technique_id}
              className="glass-panel glass-panel-hover p-4 flex flex-col justify-between space-y-3"
            >
              <div className="flex items-start justify-between">
                <div>
                  <span className="font-mono text-xs font-bold text-indigo-400 bg-indigo-500/10 px-2 py-0.5 rounded border border-indigo-500/20">
                    {tech.technique_id}
                  </span>
                  <h4 className="text-sm font-semibold text-slate-200 mt-1.5">
                    {tech.name}
                  </h4>
                </div>
                <span
                  className={`text-xs px-2.5 py-0.5 rounded-full font-medium border capitalize ${getConfidenceBadge(
                    tech.confidence
                  )}`}
                >
                  {tech.confidence}
                </span>
              </div>

              {tech.description && (
                <p className="text-xs text-slate-400 line-clamp-2">
                  {tech.description}
                </p>
              )}

              {tech.triggering_event_ids && tech.triggering_event_ids.length > 0 && (
                <div className="pt-2 border-t border-slate-800 flex items-center justify-between text-[11px] text-slate-400 font-mono">
                  <span>Triggered by {tech.triggering_event_ids.length} event(s)</span>
                  <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
