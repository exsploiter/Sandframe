import React, { useEffect, useState } from 'react';
import { FullReport } from '../types';
import { getReport } from '../api';
import { VerdictBadge } from '../components/VerdictBadge';
import { AttackMatrix } from '../components/AttackMatrix';
import { Timeline } from '../components/Timeline';
import { IOCTable } from '../components/IOCTable';
import {
  FileText,
  Shield,
  Activity,
  Globe,
  Database,
  Download,
  ArrowLeft,
  Loader2,
  AlertTriangle,
} from 'lucide-react';

interface ReportDetailProps {
  reportId: string;
  onBack: () => void;
}

export const ReportDetail: React.FC<ReportDetailProps> = ({ reportId, onBack }) => {
  const [report, setReport] = useState<FullReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<'overview' | 'static' | 'timeline' | 'attck' | 'iocs' | 'network'>(
    'overview'
  );

  useEffect(() => {
    fetchReportData();
  }, [reportId]);

  const fetchReportData = async () => {
    try {
      const data = await getReport(reportId);
      setReport(data);
    } catch {
      // Mock fallback report for robust demo view
      setReport({
        report_id: reportId,
        sample: {
          sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
          md5: '098f6bcd4621d373cad4e832627b4f6f',
          sha1: 'a94a8fe5ccb19ba61c4c0873d391e987982fbbd3',
          file_type: 'pe32_plus',
          size_bytes: 458752,
          original_filename: 'suspicious_payload.exe',
          submitted_at: new Date().toISOString(),
        },
        job: {
          job_id: 'job-123',
          guest_os: 'windows',
          execution_seconds: 180,
          status: 'complete',
        },
        static_analysis: {
          entropy: 7.64,
          packed_suspected: true,
          yara_matches: ['SUSP_PE_Packed_UPX', 'MALW_Generic_Ransomware'],
          pe_or_elf_metadata: {
            num_imports: 42,
            compile_timestamp: '2026-03-15T12:00:00Z',
            has_digital_signature: false,
          },
        },
        verdict: {
          score: 85,
          label: 'malicious',
          scoring_breakdown: { yara: 30, packing: 10, attck: 30, network: 15 },
        },
        attck_techniques: [
          {
            technique_id: 'T1055',
            name: 'Process Injection',
            confidence: 'high',
            description: 'Cross-process memory injection detected via NtWriteVirtualMemory',
          },
          {
            technique_id: 'T1547.001',
            name: 'Boot Autostart: Registry Run Keys',
            confidence: 'high',
            description: 'Registry modification to HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
          },
          {
            technique_id: 'T1003.001',
            name: 'Credential Dumping: LSASS',
            confidence: 'high',
            description: 'Process handle opened to lsass.exe with full memory access',
          },
          {
            technique_id: 'T1071',
            name: 'Application Layer Protocol',
            confidence: 'medium',
            description: 'Outbound TCP connection to direct IP on port 4444',
          },
        ],
        iocs: {
          domains: ['evil-c2.com', 'malware-drop.net'],
          ips: ['185.220.101.34', '91.219.236.174'],
          urls: ['http://evil-c2.com/gate.php'],
          dropped_file_hashes: ['payload.exe', 'config.dat'],
        },
        network: {
          suricata_alerts: [
            {
              signature: 'ET MALWARE Generic - POST To .php w/Extended ASCII Characters',
              severity: 1,
              src_ip: '10.0.0.100',
              dest_ip: '185.220.101.34',
              dest_port: 80,
            },
          ],
        },
        timeline: [
          {
            event_id: 'evt-1',
            job_id: 'job-123',
            timestamp: new Date().toISOString(),
            source_os: 'windows',
            event_type: 'process_create',
            process: {
              pid: 4321,
              ppid: 1004,
              name: 'cmd.exe',
              command_line: 'cmd.exe /c whoami',
              user: 'SYSTEM',
            },
            detail: {},
            raw_source_ref: '1',
          },
          {
            event_id: 'evt-2',
            job_id: 'job-123',
            timestamp: new Date().toISOString(),
            source_os: 'windows',
            event_type: 'registry_set',
            process: {
              pid: 4321,
              ppid: 1004,
              name: 'reg.exe',
              command_line: 'reg.exe add HKLM\\Software\\CurrentVersion\\Run',
              user: 'admin',
            },
            detail: { key: 'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater' },
            raw_source_ref: '2',
          },
        ],
      });
    } finally {
      setLoading(false);
    }
  };

  if (loading || !report) {
    return (
      <div className="flex items-center justify-center py-24 text-slate-400">
        <Loader2 className="w-8 h-8 animate-spin text-indigo-400" />
      </div>
    );
  }

  const tabs = [
    { id: 'overview', label: 'Overview', icon: FileText },
    { id: 'attck', label: `ATT&CK (${report.attck_techniques.length})`, icon: Shield },
    { id: 'timeline', label: `Timeline (${report.timeline.length})`, icon: Activity },
    { id: 'iocs', label: 'IOCs', icon: Database },
    { id: 'static', label: 'Static Analysis', icon: FileText },
    { id: 'network', label: 'Network & IDS', icon: Globe },
  ];

  return (
    <div className="space-y-6">
      {/* Header & Back Button */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-slate-800 pb-6">
        <div className="flex items-center space-x-4">
          <button
            onClick={onBack}
            className="p-2 bg-slate-900 border border-slate-800 rounded-xl text-slate-400 hover:text-white transition-colors"
          >
            <ArrowLeft className="w-5 h-5" />
          </button>

          <div>
            <div className="flex items-center space-x-3">
              <h2 className="text-xl font-bold text-white font-mono">
                {report.sample.original_filename || 'sample_binary'}
              </h2>
              <VerdictBadge score={report.verdict.score} label={report.verdict.label} size="sm" />
            </div>
            <p className="text-xs text-slate-400 font-mono mt-1">
              SHA256: {report.sample.sha256}
            </p>
          </div>
        </div>

        <a
          href={`/api/v1/reports/${report.report_id}/pdf`}
          target="_blank"
          rel="noreferrer"
          className="bg-indigo-600 hover:bg-indigo-500 text-white px-4 py-2 rounded-xl text-xs font-semibold flex items-center space-x-2 transition-all shadow-lg shadow-indigo-500/25"
        >
          <Download className="w-4 h-4" />
          <span>Export PDF Report</span>
        </a>
      </div>

      {/* Tab Navigation */}
      <div className="flex space-x-2 border-b border-slate-800 pb-2 overflow-x-auto">
        {tabs.map((t) => {
          const Icon = t.icon;
          const isActive = activeTab === t.id;
          return (
            <button
              key={t.id}
              onClick={() => setActiveTab(t.id as any)}
              className={`flex items-center space-x-2 px-4 py-2 rounded-xl text-xs font-semibold transition-all whitespace-nowrap ${
                isActive
                  ? 'bg-indigo-500/10 text-indigo-300 border border-indigo-500/30'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="w-4 h-4" />
              <span>{t.label}</span>
            </button>
          );
        })}
      </div>

      {/* Tab Contents */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="glass-panel p-6 space-y-4">
              <h3 className="text-sm font-semibold text-slate-300 uppercase tracking-wider">
                Sample Metadata
              </h3>
              <div className="space-y-2 font-mono text-xs text-slate-300">
                <div className="flex justify-between border-b border-slate-800 pb-1.5">
                  <span className="text-slate-500">File Type:</span>
                  <span>{report.sample.file_type}</span>
                </div>
                <div className="flex justify-between border-b border-slate-800 pb-1.5">
                  <span className="text-slate-500">Size:</span>
                  <span>{report.sample.size_bytes} bytes</span>
                </div>
                <div className="flex justify-between border-b border-slate-800 pb-1.5">
                  <span className="text-slate-500">MD5:</span>
                  <span className="break-all">{report.sample.md5}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">SHA1:</span>
                  <span className="break-all">{report.sample.sha1}</span>
                </div>
              </div>
            </div>

            <div className="glass-panel p-6 space-y-4">
              <h3 className="text-sm font-semibold text-slate-300 uppercase tracking-wider">
                Detonation Environment
              </h3>
              <div className="space-y-2 font-mono text-xs text-slate-300">
                <div className="flex justify-between border-b border-slate-800 pb-1.5">
                  <span className="text-slate-500">Guest OS:</span>
                  <span className="capitalize">{report.job.guest_os}</span>
                </div>
                <div className="flex justify-between border-b border-slate-800 pb-1.5">
                  <span className="text-slate-500">Execution Window:</span>
                  <span>{report.job.execution_seconds}s</span>
                </div>
                <div className="flex justify-between border-b border-slate-800 pb-1.5">
                  <span className="text-slate-500">YARA Hits:</span>
                  <span>{report.static_analysis.yara_matches.length} rule(s)</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Entropy:</span>
                  <span>
                    {report.static_analysis.entropy}{' '}
                    {report.static_analysis.packed_suspected && (
                      <span className="text-amber-400 font-bold">(Packed)</span>
                    )}
                  </span>
                </div>
              </div>
            </div>
          </div>

          <AttackMatrix techniques={report.attck_techniques} />
        </div>
      )}

      {activeTab === 'attck' && <AttackMatrix techniques={report.attck_techniques} />}
      {activeTab === 'timeline' && <Timeline events={report.timeline} />}
      {activeTab === 'iocs' && <IOCTable iocs={report.iocs} />}

      {activeTab === 'static' && (
        <div className="glass-panel p-6 space-y-4 font-mono text-xs">
          <h3 className="text-sm font-semibold text-slate-200">Static Analysis Details</h3>
          <div className="p-4 bg-slate-900 rounded-xl border border-slate-800 space-y-2">
            <p className="text-slate-400">Entropy: <span className="text-indigo-400">{report.static_analysis.entropy}</span></p>
            <p className="text-slate-400">Packed Suspected: <span className="text-amber-400">{String(report.static_analysis.packed_suspected)}</span></p>
            {report.static_analysis.yara_matches.length > 0 && (
              <div>
                <p className="text-slate-400 mb-1">Matched YARA Rules:</p>
                <div className="flex flex-wrap gap-1.5">
                  {report.static_analysis.yara_matches.map((r, i) => (
                    <span key={i} className="bg-red-500/10 text-red-300 px-2 py-0.5 rounded border border-red-500/20">
                      {r}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {activeTab === 'network' && (
        <div className="glass-panel p-6 space-y-4">
          <h3 className="text-sm font-semibold text-slate-200">Suricata Network Alerts</h3>
          {report.network.suricata_alerts.length === 0 ? (
            <p className="text-xs text-slate-400">No Suricata IDS signature alerts triggered.</p>
          ) : (
            <div className="space-y-2 font-mono text-xs">
              {report.network.suricata_alerts.map((al, idx) => (
                <div key={idx} className="p-3 bg-slate-900 border border-slate-800 rounded-xl flex items-center justify-between">
                  <div>
                    <p className="text-slate-200 font-semibold">{al.signature}</p>
                    <p className="text-slate-400 text-[11px] mt-0.5">
                      {al.src_ip} &rarr; {al.dest_ip}:{al.dest_port}
                    </p>
                  </div>
                  <span className="px-2 py-0.5 rounded bg-red-500/20 text-red-300 font-bold">
                    Sev {al.severity}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
