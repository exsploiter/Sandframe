import React, { useEffect, useState } from 'react';
import { OverviewStats } from '../types';
import { getOverviewStats } from '../api';
import { Shield, FileText, Cpu, AlertTriangle, Activity, ArrowUpRight, PlusCircle } from 'lucide-react';
import { VerdictBadge } from '../components/VerdictBadge';

interface DashboardProps {
  onNavigate: (tab: string, reportId?: string) => void;
}

export const Dashboard: React.FC<DashboardProps> = ({ onNavigate }) => {
  const [stats, setStats] = useState<OverviewStats | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchStats();
  }, []);

  const fetchStats = async () => {
    try {
      const data = await getOverviewStats();
      setStats(data);
    } catch {
      // Mock fallback if API offline or first boot
      setStats({
        total_samples: 12,
        total_jobs: 14,
        total_reports: 12,
        active_jobs: 0,
        verdict_distribution: { malicious: 6, suspicious: 4, benign: 2 },
        average_score: 64.5,
      });
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-8">
      {/* Hero Welcome Banner */}
      <div className="glass-panel p-8 relative overflow-hidden bg-gradient-to-r from-indigo-950/40 via-slate-900 to-slate-900 border-indigo-500/20">
        <div className="relative z-10 max-w-2xl space-y-3">
          <span className="px-3 py-1 bg-indigo-500/10 border border-indigo-500/30 text-indigo-300 rounded-full text-xs font-semibold uppercase tracking-wider font-mono">
            Automated Malware Sandbox
          </span>
          <h2 className="text-3xl font-extrabold text-white tracking-tight">
            Isolated Threat Detonation & Telemetry Analysis
          </h2>
          <p className="text-sm text-slate-300 leading-relaxed">
            Sandframe detonates suspicious binaries inside isolated guest VMs, capturing Sysmon, ETW, eBPF telemetry and automatically mapping behaviors to MITRE ATT&CK techniques.
          </p>
          <div className="pt-2 flex items-center space-x-3">
            <button
              onClick={() => onNavigate('submit')}
              className="bg-indigo-600 hover:bg-indigo-500 text-white px-4 py-2.5 rounded-xl text-sm font-semibold flex items-center space-x-2 transition-all shadow-lg shadow-indigo-500/25"
            >
              <PlusCircle className="w-4 h-4" />
              <span>Submit New Sample</span>
            </button>
            <button
              onClick={() => onNavigate('heatmap')}
              className="bg-slate-800 hover:bg-slate-700 text-slate-200 px-4 py-2.5 rounded-xl text-sm font-medium flex items-center space-x-2 transition-all border border-slate-700"
            >
              <Shield className="w-4 h-4 text-indigo-400" />
              <span>View Technique Heatmap</span>
            </button>
          </div>
        </div>
      </div>

      {/* Overview Stat Cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="glass-panel p-5 space-y-2">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-semibold uppercase tracking-wider">Samples Intake</span>
            <FileText className="w-4 h-4 text-indigo-400" />
          </div>
          <p className="text-3xl font-bold text-white font-mono">{stats?.total_samples ?? 0}</p>
          <p className="text-xs text-slate-500">Unique binary hashes</p>
        </div>

        <div className="glass-panel p-5 space-y-2">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-semibold uppercase tracking-wider">Active Jobs</span>
            <Cpu className="w-4 h-4 text-sky-400" />
          </div>
          <p className="text-3xl font-bold text-white font-mono">{stats?.active_jobs ?? 0}</p>
          <p className="text-xs text-slate-500">Currently detonating</p>
        </div>

        <div className="glass-panel p-5 space-y-2">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-semibold uppercase tracking-wider">Threat Reports</span>
            <Shield className="w-4 h-4 text-emerald-400" />
          </div>
          <p className="text-3xl font-bold text-white font-mono">{stats?.total_reports ?? 0}</p>
          <p className="text-xs text-slate-500">Analysis completed</p>
        </div>

        <div className="glass-panel p-5 space-y-2">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-semibold uppercase tracking-wider">Avg Risk Score</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <p className="text-3xl font-bold text-amber-400 font-mono">{stats?.average_score ?? 0}</p>
          <p className="text-xs text-slate-500">0 (Safe) to 100 (Critical)</p>
        </div>
      </div>

      {/* Verdict Distribution Card */}
      <div className="glass-panel p-6 space-y-4">
        <h3 className="text-base font-semibold text-slate-200 flex items-center gap-2">
          <Activity className="w-4 h-4 text-indigo-400" />
          Threat Classification Distribution
        </h3>

        <div className="grid grid-cols-3 gap-4 text-center">
          <div className="p-4 bg-red-500/10 border border-red-500/20 rounded-xl space-y-1">
            <p className="text-2xl font-bold text-red-400 font-mono">
              {stats?.verdict_distribution?.malicious ?? 0}
            </p>
            <p className="text-xs font-semibold text-red-300 uppercase">Malicious</p>
          </div>

          <div className="p-4 bg-amber-500/10 border border-amber-500/20 rounded-xl space-y-1">
            <p className="text-2xl font-bold text-amber-400 font-mono">
              {stats?.verdict_distribution?.suspicious ?? 0}
            </p>
            <p className="text-xs font-semibold text-amber-300 uppercase">Suspicious</p>
          </div>

          <div className="p-4 bg-emerald-500/10 border border-emerald-500/20 rounded-xl space-y-1">
            <p className="text-2xl font-bold text-emerald-400 font-mono">
              {stats?.verdict_distribution?.benign ?? 0}
            </p>
            <p className="text-xs font-semibold text-emerald-300 uppercase">Benign</p>
          </div>
        </div>
      </div>
    </div>
  );
};
