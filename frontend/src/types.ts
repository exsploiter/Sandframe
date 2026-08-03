export interface SampleMeta {
  sha256: string;
  md5: string;
  sha1: string;
  file_type: string;
  size_bytes: number;
  original_filename?: string;
  submitted_at: string;
}

export interface JobMeta {
  job_id: string;
  guest_os: 'windows' | 'linux';
  execution_seconds: number;
  status: 'queued' | 'provisioning' | 'detonating' | 'analyzing' | 'complete' | 'failed';
  started_at?: string;
  completed_at?: string;
  failure_reason?: string;
}

export interface StaticAnalysis {
  entropy: number;
  packed_suspected: boolean;
  yara_matches: string[];
  pe_or_elf_metadata: Record<string, any>;
  hashes?: {
    md5: string;
    sha1: string;
    sha256: string;
  };
}

export interface Verdict {
  score: number;
  label: 'benign' | 'suspicious' | 'malicious';
  scoring_breakdown: Record<string, number>;
}

export interface AttckTechnique {
  technique_id: string;
  name: string;
  confidence: 'high' | 'medium' | 'low';
  description?: string;
  triggering_event_ids?: string[];
}

export interface IOCs {
  domains: string[];
  ips: string[];
  dropped_file_hashes: string[];
  urls: string[];
}

export interface SuricataAlert {
  signature: string;
  severity: number;
  src_ip: string;
  dest_ip: string;
  dest_port: number;
}

export interface NormalizedEvent {
  event_id: string;
  job_id: string;
  timestamp: string;
  source_os: 'windows' | 'linux';
  event_type: string;
  process: {
    pid: number;
    ppid: number;
    name: string;
    command_line: string;
    user: string;
    hashes?: Record<string, string>;
  };
  detail: Record<string, any>;
  raw_source_ref: string;
}

export interface FullReport {
  report_id: string;
  sample: SampleMeta;
  job: JobMeta;
  static_analysis: StaticAnalysis;
  verdict: Verdict;
  attck_techniques: AttckTechnique[];
  iocs: IOCs;
  network: {
    pcap_artifact_ref?: string;
    suricata_alerts: SuricataAlert[];
  };
  timeline: NormalizedEvent[];
  artifacts?: Record<string, any>;
}

export interface HeatmapData {
  total_reports: number;
  techniques: {
    technique_id: string;
    technique_name: string;
    total_count: number;
    by_confidence: {
      high: number;
      medium: number;
      low: number;
    };
  }[];
}

export interface OverviewStats {
  total_samples: number;
  total_jobs: number;
  total_reports: number;
  active_jobs: number;
  verdict_distribution: {
    malicious: number;
    suspicious: number;
    benign: number;
  };
  average_score: number;
}
