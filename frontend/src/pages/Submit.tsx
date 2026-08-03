import React, { useState } from 'react';
import { FileUpload } from '../components/FileUpload';
import { createJob, submitUrl, uploadSample } from '../api';
import { UploadCloud, Globe, Cpu, ArrowRight, CheckCircle2, AlertCircle } from 'lucide-react';

interface SubmitProps {
  onJobCreated: (jobId: string) => void;
}

export const Submit: React.FC<SubmitProps> = ({ onJobCreated }) => {
  const [tab, setTab] = useState<'file' | 'url'>('file');
  const [file, setFile] = useState<File | null>(null);
  const [url, setUrl] = useState<string>('');
  const [guestOs, setGuestOs] = useState<'windows' | 'linux'>('windows');
  const [executionSeconds, setExecutionSeconds] = useState<number>(180);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);

    try {
      let sha256 = '';
      if (tab === 'file') {
        if (!file) throw new Error('Please select a binary file first');
        const uploadRes = await uploadSample(file);
        sha256 = uploadRes.sha256;
      } else {
        if (!url) throw new Error('Please enter a valid URL');
        const urlRes = await submitUrl(url);
        sha256 = urlRes.sha256;
      }

      // Create detonation job
      const jobRes = await createJob(sha256, guestOs, executionSeconds);
      onJobCreated(jobRes.job_id);
    } catch (err: any) {
      setError(err.message || 'Submission failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="max-w-3xl mx-auto space-y-6">
      <div className="space-y-1">
        <h2 className="text-xl font-bold text-white flex items-center gap-2">
          <UploadCloud className="w-5 h-5 text-indigo-400" />
          Submit Sample for Detonation
        </h2>
        <p className="text-xs text-slate-400">
          Upload a suspicious binary or submit a URL to trigger isolated sandbox detonation.
        </p>
      </div>

      {/* Mode Switcher */}
      <div className="flex space-x-2 border-b border-slate-800 pb-2">
        <button
          onClick={() => setTab('file')}
          className={`flex items-center space-x-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all ${
            tab === 'file'
              ? 'bg-indigo-500/10 text-indigo-300 border border-indigo-500/30'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <UploadCloud className="w-4 h-4" />
          <span>File Upload (PE / ELF / Script)</span>
        </button>

        <button
          onClick={() => setTab('url')}
          className={`flex items-center space-x-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all ${
            tab === 'url'
              ? 'bg-indigo-500/10 text-indigo-300 border border-indigo-500/30'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Globe className="w-4 h-4" />
          <span>URL Detonation</span>
        </button>
      </div>

      <form onSubmit={handleSubmit} className="glass-panel p-6 space-y-6">
        {tab === 'file' ? (
          <FileUpload onFileSelected={setFile} />
        ) : (
          <div className="space-y-2">
            <label className="text-xs font-semibold text-slate-300">Target URL</label>
            <input
              type="url"
              placeholder="https://malicious-domain.com/payload.exe"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              className="w-full bg-slate-900 border border-slate-700 rounded-xl px-4 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-indigo-500 font-mono"
              required
            />
          </div>
        )}

        {/* Execution Options */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-4 border-t border-slate-800">
          <div className="space-y-2">
            <label className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
              <Cpu className="w-4 h-4 text-indigo-400" />
              Target Guest Operating System
            </label>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => setGuestOs('windows')}
                className={`py-2 px-3 rounded-lg text-xs font-semibold border transition-all ${
                  guestOs === 'windows'
                    ? 'bg-indigo-500/20 border-indigo-500 text-indigo-300'
                    : 'bg-slate-900 border-slate-700 text-slate-400 hover:bg-slate-800'
                }`}
              >
                Windows 10 / Sysmon
              </button>

              <button
                type="button"
                onClick={() => setGuestOs('linux')}
                className={`py-2 px-3 rounded-lg text-xs font-semibold border transition-all ${
                  guestOs === 'linux'
                    ? 'bg-indigo-500/20 border-indigo-500 text-indigo-300'
                    : 'bg-slate-900 border-slate-700 text-slate-400 hover:bg-slate-800'
                }`}
              >
                Linux / eBPF
              </button>
            </div>
          </div>

          <div className="space-y-2">
            <label className="text-xs font-semibold text-slate-300">
              Execution Time Window (Seconds)
            </label>
            <select
              value={executionSeconds}
              onChange={(e) => setExecutionSeconds(Number(e.target.value))}
              className="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-indigo-500 font-mono"
            >
              <option value={60}>60 seconds (Quick triage)</option>
              <option value={180}>180 seconds (Standard)</option>
              <option value={300}>300 seconds (Deep observe)</option>
            </select>
          </div>
        </div>

        {error && (
          <div className="flex items-center gap-2 p-3 bg-red-500/10 border border-red-500/20 rounded-xl text-xs text-red-400">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <button
          type="submit"
          disabled={submitting}
          className="w-full bg-gradient-to-r from-indigo-600 to-indigo-500 hover:from-indigo-500 hover:to-indigo-400 text-white py-3 px-4 rounded-xl text-sm font-semibold flex items-center justify-center space-x-2 transition-all shadow-lg shadow-indigo-500/25 disabled:opacity-50"
        >
          <span>{submitting ? 'Submitting & Provisioning VM...' : 'Start Detonation Job'}</span>
          <ArrowRight className="w-4 h-4" />
        </button>
      </form>
    </div>
  );
};
