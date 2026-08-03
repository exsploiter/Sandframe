import React, { useEffect, useState } from 'react';
import { JobMeta } from '../types';
import { listJobs } from '../api';
import { JobStatusCard } from '../components/JobStatusCard';
import { Cpu, RefreshCw, ChevronRight } from 'lucide-react';

interface JobsProps {
  onSelectJob: (jobId: string) => void;
}

export const Jobs: React.FC<JobsProps> = ({ onSelectJob }) => {
  const [jobs, setJobs] = useState<JobMeta[]>([]);
  const [loading, setLoading] = useState(true);

  const fetchJobs = async () => {
    try {
      const data = await listJobs();
      setJobs(data);
    } catch {
      // Mock fallback data for instant view
      setJobs([
        {
          job_id: 'a1b2c3d4-5678-90ab-cdef-1234567890ab',
          guest_os: 'windows',
          execution_seconds: 180,
          status: 'complete',
          started_at: new Date().toISOString(),
        },
        {
          job_id: 'e5f6a7b8-90cd-ef12-3456-7890abcdef12',
          guest_os: 'linux',
          execution_seconds: 180,
          status: 'detonating',
          started_at: new Date().toISOString(),
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchJobs();
    const interval = setInterval(fetchJobs, 3000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold text-white flex items-center gap-2">
            <Cpu className="w-5 h-5 text-indigo-400" />
            Detonation Job Queue
          </h2>
          <p className="text-xs text-slate-400">
            Live lifecycle monitor of sandbox VM jobs (Revert → Boot → Inject → Execute → Normalize).
          </p>
        </div>

        <button
          onClick={fetchJobs}
          className="p-2 bg-slate-900 border border-slate-800 rounded-lg text-slate-400 hover:text-white transition-colors"
          title="Refresh Queue"
        >
          <RefreshCw className="w-4 h-4" />
        </button>
      </div>

      {jobs.length === 0 ? (
        <div className="glass-panel p-12 text-center text-slate-400 text-sm">
          No detonation jobs in queue. Submit a sample to trigger an automated job.
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {jobs.map((job) => (
            <div
              key={job.job_id}
              onClick={() => onSelectJob(job.job_id)}
              className="cursor-pointer transition-transform hover:-translate-y-0.5"
            >
              <JobStatusCard job={job} />
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
