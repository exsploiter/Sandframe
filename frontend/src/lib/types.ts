/* Shapes of the Sandframe API (report schema sandframe.report/2). Kept loose where the engine varies by file type. */

export type Verdict = "clean" | "low" | "suspicious" | "malicious";
export type Kind = "file" | "hash" | "url";
export type Status = "queued" | "running" | "complete" | "failed";

export interface Evidence {
  source: string;
  category: string;
  title: string;
  detail: string;
  severity: number;
  attck: string[];
  benign?: boolean;
  family?: string;
  child_source?: string;
  phase?: string;
}

export interface Factor extends Evidence {
  contribution: number;
  kind?: string;
}

export interface VerdictInfo {
  label: Verdict;
  score: number;
  confidence: "low" | "medium" | "high";
  family: string | null;
  raw_score: number;
  summary: string;
  factors: Factor[];
  adjustments: { title: string; detail: string; delta?: number; kind?: string }[];
  benign_factors: { title: string; detail: string; weight?: number }[];
  formula: string;
  evidence_count?: number;
}

export interface Technique {
  id: string;
  name: string;
  url: string;
  tactics: string[];
  sources: string[];
  evidence: string[];
  confidence: "low" | "medium" | "high";
  max_severity: number;
}

export interface IntelResult {
  source: string;
  status: "found" | "not_found" | "error" | "skipped" | "unconfigured" | string;
  verdict?: string;
  family?: string;
  threat?: string;
  detections?: string;
  score?: number;
  tags?: string[];
  link?: string;
  note?: string;
  first_seen?: string;
  [k: string]: unknown;
}

export interface Iocs {
  urls: string[];
  domains: string[];
  ips: { value: string; scope: string }[];
  emails: string[];
  registry_keys: string[];
  file_paths: string[];
  pdb_paths: string[];
  user_agents: string[];
  mutexes: string[];
  cves: string[];
  messaging: string[];
  wallets: { coin: string; address: string }[];
  base64: { encoded: string; decoded: string }[];
  suspicious: { category: string; title: string; match: string; severity: number; attck?: string[]; found_in?: string }[];
}

export interface PhaseSection {
  status: "ok" | "pending" | "skipped" | "error" | "timeout" | string;
  reason?: string;
  [k: string]: any;
}

export interface Report {
  schema: string;
  engine_version: string;
  analyzed_at: string;
  updated_at?: string;
  subject: {
    filename: string | null;
    size: number | null;
    hashes: Record<string, string>;
    file_type: { family: string; label: string; mime?: string; os?: string; arch?: string; bits?: number; executable?: boolean; dotnet?: boolean; subtype?: string };
    extension_mismatch?: string | null;
    double_extension?: string | null;
  };
  stats?: { entropy: number; entropy_profile: number[]; printable_ratio: number; null_ratio: number };
  static: Record<string, any>;
  strings: { count: number; interesting: string[] };
  yara: { rule: string; namespace: string; description?: string; author?: string; score?: number; tags?: string[]; family?: string; reference?: string; target?: string }[];
  children: { name: string; size: number; sha256: string; file_type: { label: string; family: string }; verdict: { label: Verdict; score: number }; evidence_count?: number; iocs?: any }[];
  payloads: { label: string; sha256: string; size: number; source?: string; yara?: string[]; file_type?: string }[];
  emulation: PhaseSection;
  capa: PhaseSection;
  intel: { hash: IntelResult[]; indicators: Record<string, IntelResult[]>; configured: Record<string, boolean> };
  evidence: Evidence[];
  iocs: Iocs;
  attck: Technique[];
  verdict: VerdictInfo;
  coverage: Record<string, string>;
  timings: Record<string, number>;
  errors: string[];
  skipped: Record<string, string>;
  dynamic_target?: { kind: string; name: string; size: number; sha256: string } | null;
  url?: Record<string, any>;
}

export interface AiSummary {
  model?: string;
  error?: string;
  headline?: string;
  executive_summary?: string;
  technical_analysis?: string;
  kill_chain?: { stage: string; detail: string }[];
  recommended_actions?: string[];
  detection_ideas?: string[];
  confidence_note?: string;
  false_positive_assessment?: string;
}

export interface TaskRow {
  phase: "core" | "emulation" | "capa" | "finalize";
  status: "pending" | "running" | "done" | "failed" | "skipped";
  attempts: number;
  error: string | null;
}

export interface AnalysisSummary {
  id: string;
  kind: Kind;
  status: Status;
  stage: string | null;
  progress: number;
  message: string | null;
  filename: string | null;
  size: number | null;
  sha256: string | null;
  md5?: string | null;
  file_type: string | null;
  file_family: string | null;
  verdict: Verdict | null;
  score: number | null;
  confidence: string | null;
  family: string | null;
  tags: string[];
  is_public: boolean;
  source_url: string | null;
  created_at: string;
  completed_at: string | null;
  share_token?: string | null;
}

export interface Analysis extends AnalysisSummary {
  report: Report | null;
  ai: AiSummary | null;
  error: string | null;
  options?: Record<string, unknown>;
  tasks?: TaskRow[];
  imphash?: string | null;
  ssdeep?: string | null;
}

export interface Meta {
  version: string;
  limits: { max_upload_mb: number; guest_per_hour: number; user_per_hour: number; ai_per_day: number };
  engines: { yara_rules: number; capa: boolean; emulation: string; ai: boolean };
  intel: Record<string, boolean>;
  attack: { tactics: { id: string; name: string; shortname: string }[] };
}

export interface RunEvent {
  type: "start" | "progress" | "heartbeat" | "phase_done" | "error" | "end" | "idle";
  phase?: string;
  stage?: string;
  progress?: number;
  message?: string;
  pending?: { phase: string; status: string }[];
}
