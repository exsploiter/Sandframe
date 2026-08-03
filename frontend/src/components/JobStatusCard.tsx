import React from 'react';
import { JobMeta } from '../types';
import { Clock, Cpu, CheckCircle, AlertOctagon, Loader2 } from 'lucide-react';

interface JobStatusCardProps {
  job: JobMeta;
}

export const JobStatusCard: React.FC<JobStatusCardProps> = ({ job }) => {
  const steps = ['queued', 'provisioning', 'detonating', 'analyzing', 'complete'];
  const isFailed = job.status === 'failed';
  const currentStepIndex = isFailed ? -1 : steps.indexOf(job.status);

  const getStepProgress = () => {
    if (isFailed) return 100;
    if (currentStepIndex === -1) return 0;
    return ((currentStepIndex + 1) / steps.length) * 100;
  };

  return (
    <div className="glass-panel p-5 space-y-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <div className="p-2.5 bg-slate-800 rounded-lg text-indigo-400 border border-slate-700">
            <Cpu className="w-5 h-5" />
          </div>
          <div>
            <h4 className="text-sm font-semibold text-slate-200 font-mono">
              Job #{job.job_id.slice(0, 8)}
            </h4>
            <p className="text-xs text-slate-400">
              OS: <span className="capitalize text-slate-300">{job.guest_os}</span> • Window: {job.execution_seconds}s
            </p>
          </div>
        </div>

        <div className="flex items-center space-x-2">
          {isFailed ? (
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-red-500/10 text-red-400 border border-red-500/30">
              <AlertOctagon className="w-3.5 h-3.5" /> Failed
            </span>
          ) : job.status === 'complete' ? (
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
              <CheckCircle className="w-3.5 h-3.5" /> Complete
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-indigo-500/10 text-indigo-400 border border-indigo-500/30">
              <Loader2 className="w-3.5 h-3.5 animate-spin" /> {job.status}
            </span>
          )}
        </div>
      </div>

      {/* Progress bar */}
      <div className="space-y-1.5">
        <div className="flex justify-between text-xs text-slate-400 font-medium capitalize">
          <span>Status: {job.status}</span>
          <span>{Math.round(getStepProgress())}%</span>
        </div>
        <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden border border-slate-700/50">
          <div
            className={`h-full transition-all duration-500 rounded-full ${
              isFailed
                ? 'bg-red-500'
                : job.status === 'complete'
                ? 'bg-emerald-500'
                : 'bg-indigo-500 animate-pulse'
            }`}
            style={{ width: `${getStepProgress()}%` }}
          />
        </div>
      </div>

      {job.failure_reason && (
        <div className="p-3 bg-red-500/10 border border-red-500/20 rounded-lg text-xs text-red-300 font-mono">
          Reason: {job.failure_reason}
        </div>
      )}
    </div>
  );
};
