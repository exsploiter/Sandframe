# Sandframe — Product Requirements Document

**Version:** 1.0
**Status:** Draft for implementation
**Owner:** [Your Name]
**Doc type:** Engineering PRD — intended for an autonomous/AI build agent (e.g., Antigravity) or a human engineering team to implement from scratch.

---

## 1. Executive Summary

Sandframe is a self-hosted, cross-platform (Windows + Linux) automated malware analysis sandbox. A user submits a suspicious file or URL; Sandframe detonates it inside an isolated, disposable virtual machine, captures static properties, behavioral telemetry, and network traffic, normalizes all observed activity into a common event schema, maps it to MITRE ATT&CK techniques, and produces a scored analysis report with extracted IOCs — all through a web dashboard and a REST API.

Sandframe is **defensive security tooling**. It does not generate, obfuscate, or improve malware. It exists to safely observe and characterize samples that already exist, in an isolated environment the operator fully controls.

### 1.1 Goals
- Build a technically credible, portfolio-grade sandbox comparable in architecture (not scale) to CAPE / Cuckoo / Any.Run.
- Demonstrate systems-level security engineering: VM isolation, kernel/OS telemetry, network interception, static binary analysis, and detection-engineering logic (ATT&CK mapping).
- Ship incrementally in six phases (see §10) over a multi-month timeline, with a working, demoable system at the end of every phase.

### 1.2 Non-Goals
- Sandframe is not a multi-tenant SaaS product. Single-operator, self-hosted deployment only.
- Sandframe does not attempt to defeat advanced kernel-level anti-VM / anti-debug techniques in v1. This is documented as a known limitation, not solved.
- Sandframe does not include or distribute any live malware samples. The repository ships with zero real samples; all testing uses EICAR test files, synthetic PoC binaries the operator writes themselves, or samples the operator sources independently and legally (e.g., from controlled malware repositories with proper handling agreements) at their own discretion and risk, entirely outside this document's scope.
- No attempt is made to build a custom hypervisor, custom OS, or custom EDR agent from scratch — Sandframe orchestrates and normalizes output from established open-source instrumentation (Sysmon, ETW, auditd/eBPF) rather than reinventing them.

### 1.3 Success Criteria
- A sample (benign test binary or EICAR file) can be uploaded via the dashboard, detonated in an isolated Windows or Linux guest, and produce a complete report (static + behavioral + network + ATT&CK mapping) with the guest VM automatically reverted to clean state afterward, without operator intervention.
- The event normalization schema is OS-agnostic: the same report renderer and ATT&CK mapper work for both Windows and Linux telemetry without OS-specific branching in the presentation layer.
- The system survives a "detonate 20 samples back to back" soak test without manual cleanup.

---

## 2. Background & Rationale

Existing open-source sandboxes (Cuckoo, CAPEv2) are powerful but heavyweight, Windows-centric, and have accumulated significant legacy complexity. Building Sandframe from scratch — even covering a subset of their functionality — forces engagement with the actual hard problems: safe isolation, telemetry normalization across OS families, and turning raw events into analyst-usable intelligence (ATT&CK mapping) rather than a raw log dump.

This document specifies the system in enough detail that an autonomous coding agent can scaffold, implement, and wire together every component without requiring clarifying architectural decisions — while leaving pure implementation details (exact function signatures, file layouts within a module) to the agent's judgment where the *behavior* is otherwise fully specified.

---

## 3. System Architecture

### 3.1 High-Level Component Diagram (textual)

```
┌──────────────┐     ┌───────────────┐     ┌────────────────────┐
│  Web Dashboard│────▶│   REST API     │────▶│   Job Queue (Redis) │
│  (React)      │◀────│   (FastAPI)    │◀────│   + Worker Pool     │
└──────────────┘     └───────┬───────┘     └──────────┬──────────┘
                              │                         │
                       ┌──────▼──────┐          ┌───────▼────────┐
                       │  PostgreSQL  │          │  Orchestrator   │
                       │  (metadata,  │          │  (VM lifecycle) │
                       │   reports)   │          └───────┬────────┘
                       └─────────────┘                    │
                                              ┌─────────────┴─────────────┐
                                              │                           │
                                    ┌─────────▼─────────┐      ┌──────────▼─────────┐
                                    │  Windows Guest VM   │      │   Linux Guest VM    │
                                    │  (Sysmon + ETW      │      │   (eBPF/auditd      │
                                    │   agent)             │      │    agent)           │
                                    └─────────┬─────────┘      └──────────┬─────────┘
                                              │                           │
                                    ┌─────────▼───────────────────────────▼─────────┐
                                    │        Virtual Network (isolated, host-only)    │
                                    │   INetSim/FakeNet-NG + tcpdump + Suricata/Zeek  │
                                    └───────────────────────┬─────────────────────────┘
                                                             │
                                                   ┌─────────▼─────────┐
                                                   │  Normalization &   │
                                                   │  ATT&CK Mapping     │
                                                   │  Engine (Python)   │
                                                   └─────────┬─────────┘
                                                             │
                                                   ┌─────────▼─────────┐
                                                   │  Report Generator   │
                                                   │  (JSON + HTML/PDF)  │
                                                   └────────────────────┘
```

### 3.2 Component Responsibilities

| Component | Responsibility |
|---|---|
| Web Dashboard | Sample upload, job status polling, report browsing, historical technique heatmap |
| REST API (FastAPI) | Auth, sample intake, job submission, report retrieval, webhook callbacks |
| Job Queue (Redis + RQ or Celery) | Decouples API from long-running detonation jobs |
| Orchestrator | Owns full VM lifecycle: snapshot revert → boot → inject sample → trigger execution → wait → collect artifacts → snapshot revert again |
| Static Analysis Module | Pre-detonation file inspection (format parsing, hashing, entropy, YARA) |
| Windows Guest Agent | In-guest lightweight service that starts Sysmon/ETW capture and the sample, then signals completion |
| Linux Guest Agent | In-guest lightweight service that starts eBPF/auditd capture and the sample, then signals completion |
| Network Layer | Isolated virtual network with simulated internet (INetSim/FakeNet-NG), full packet capture, and IDS signature scanning |
| Normalization Engine | Converts Windows telemetry (Sysmon/ETW XML/JSON) and Linux telemetry (eBPF/auditd JSON) into one common event schema |
| ATT&CK Mapping Engine | Rule-based classifier over normalized events, tagging MITRE ATT&CK techniques |
| Report Generator | Aggregates static + behavioral + network + ATT&CK results into a verdict, IOC list, and rendered report |
| PostgreSQL | Stores job metadata, sample hashes, reports, technique history |
| Object storage (local disk or MinIO) | Stores raw artifacts: pcaps, memory dumps, dropped files, screenshots |

### 3.3 Deployment Topology

- **Host machine**: Linux host running KVM/libvirt as the hypervisor for both guest types (Windows guest runs under QEMU/KVM with virtio drivers; Linux guest runs natively under KVM).
- **Isolated virtual network**: A dedicated libvirt NAT-less "isolated" network (no bridge to the host's real LAN). All guest egress traffic is routed through a designated Simulation Host VM or the host itself acting as a controlled gateway running INetSim/FakeNet-NG, so guests believe they have internet access but never reach the real internet.
- **Application stack**: Runs on the host (or a separate management VM) — API, dashboard, DB, queue, orchestrator, workers.
- **Snapshot strategy**: Every guest VM has one "golden" snapshot taken immediately after OS install + agent install + telemetry tooling install. Every job starts by reverting to this snapshot, never reusing a "dirty" running state.

---

## 4. Detailed Functional Requirements

### 4.1 Sample Intake

- **FR-1.1**: User can upload a file (max configurable size, default 100MB) via the dashboard or `POST /api/v1/samples`.
- **FR-1.2**: User can submit a URL for analysis instead of a file (browser-based detonation is out of scope for v1; URL submission triggers a `curl`/wget-style fetch inside the guest as a stand-in, documented as a known simplification).
- **FR-1.3**: On intake, system computes MD5/SHA1/SHA256 immediately and checks against existing reports; if a report already exists for that hash, offer the option to view cached report or force re-analysis.
- **FR-1.4**: System auto-detects file type (PE32/PE32+/ELF/script/document/archive) via magic bytes + `pefile`/`LIEF` parsing, and routes to the correct guest OS automatically (with manual override available).
- **FR-1.5**: All uploaded files are immediately renamed to their SHA256 hash and stored in an object store; original filename is retained only as metadata, never used to construct a path.

### 4.2 Static Analysis (pre-detonation)

- **FR-2.1**: PE files: parse headers, sections, imports/exports, compile timestamp, digital signature presence/validity, resource table, and compute per-section + whole-file Shannon entropy (flag samples with entropy > 7.2 as "likely packed").
- **FR-2.2**: ELF files: parse headers, sections, dynamic symbol table, and same entropy analysis.
- **FR-2.3**: Run YARA against a configurable rule directory (seed with a curated open-source ruleset, e.g., a subset of the `Yara-Rules` community repo); record all matches with rule name and metadata.
- **FR-2.4**: Optional: if operator has configured a VirusTotal API key, submit the hash (not the file, to control data egress) for a reputation lookup; display vendor detection count as context only, never as the sole verdict.
- **FR-2.5**: Static analysis results are always produced, even if the operator declines to detonate the sample.

### 4.3 Detonation & Orchestration

- **FR-3.1**: On job submission, the orchestrator selects an available guest of the required OS type from a pool (configurable pool size per OS, default 2 Windows + 2 Linux).
- **FR-3.2**: Orchestrator reverts the selected guest to its golden snapshot, boots it, and waits for the in-guest agent to report "ready" (via a lightweight heartbeat over a host-only virtio-serial channel — not the simulated internet channel — to avoid the sample interfering with control signaling).
- **FR-3.3**: Orchestrator transfers the sample into the guest over the same control channel (never over the simulated-internet network) and instructs the in-guest agent to begin capture and execute the sample.
- **FR-3.4**: Execution window is time-boxed (default 180 seconds, configurable per job). Orchestrator also supports a "minimum runtime" floor and simple interaction simulation (mouse jitter / window enumeration) to mildly discourage trivial sandbox-detection sleep loops — documented as best-effort, not a guaranteed evasion countermeasure.
- **FR-3.5**: At the end of the execution window (or on early agent-reported completion), orchestrator collects: full telemetry log, dropped/modified files, a full memory snapshot, and a screenshot (Windows: via guest agent; Linux: via virtual framebuffer capture if a GUI session is used, otherwise skipped).
- **FR-3.6**: Orchestrator halts the guest and reverts it to the golden snapshot again before returning it to the available pool — guests are never reused in a "dirty" state under any circumstance, including job failure or crash.
- **FR-3.7**: If a job fails (timeout, agent crash, VM crash), the system still reverts the snapshot, marks the job as `failed` with a reason code, and does not silently drop it.

### 4.4 Behavioral Telemetry — Windows

- **FR-4.1**: Golden Windows image ships with Sysmon installed and configured with a curated `sysmon-config.xml` covering: process creation (Event ID 1), network connection (3), image/DLL load (7), file creation (11), registry set/rename (12/13/14), process access (10, for credential-dumping-style access to LSASS), and named pipe creation (17/18).
- **FR-4.2**: In-guest agent also enables a minimal ETW trace session for API-level detail Sysmon doesn't cover if needed in later iterations (documented as a Phase 3+ stretch item, not required for MVP).
- **FR-4.3**: Raw Sysmon event log (EVTX) is exported and shipped back to the host at end of execution; host-side parser converts EVTX → JSON.

### 4.5 Behavioral Telemetry — Linux

- **FR-5.1**: Golden Linux image ships with either (a) a minimal eBPF-based syscall/process tracer (built on an existing library such as `bcc`/`libbpf`, not written from scratch at the kernel level) or (b) `auditd` with a curated ruleset, selectable via config, with eBPF as the preferred default.
- **FR-5.2**: Captured events: process exec (with full argv), file open/write/unlink, network connect/bind, and (if using eBPF) raw syscall counts for anomaly context.
- **FR-5.3**: Captured telemetry is exported as JSON and shipped back to the host at end of execution.

### 4.6 Normalization Layer

- **FR-6.1**: Define one canonical event schema (see §6.1) that both the Windows parser and Linux parser must emit into. This is the architectural core of the "standout feature" — no downstream component (ATT&CK mapper, report renderer, dashboard) may contain OS-specific branching logic; they operate only on normalized events.
- **FR-6.2**: Normalization must preserve a reference back to the raw source event (raw EVTX record ID or eBPF event ID) for analyst drill-down, even though the mapping/report layers only consume the normalized form.

### 4.7 Network Analysis

- **FR-7.1**: Full packet capture (`tcpdump -w`) on the guest's virtual interface for the entire execution window.
- **FR-7.2**: INetSim (Linux guests) or FakeNet-NG (Windows guests) intercepts and simulates common protocols (DNS, HTTP, HTTPS via a local CA, SMTP, FTP) so the sample believes it has real internet access; all "responses" are logged.
- **FR-7.3**: Post-capture, run Suricata (with the ET Open ruleset or similar) against the pcap for signature-based alerts.
- **FR-7.4**: Extract IOCs automatically: contacted domains/IPs, User-Agent strings, any files downloaded during execution, JA3/JA3S TLS fingerprints where feasible.

### 4.8 ATT&CK Mapping Engine

- **FR-8.1**: A rule-based engine (not ML in v1 — explicitly deferred, see §9) evaluates the normalized event stream against a curated set of detection rules, each rule mapped to one or more MITRE ATT&CK technique IDs.
- **FR-8.2**: MVP rule coverage (minimum viable set, expand over time): process injection patterns (T1055), registry-run-key persistence (T1547.001) / cron-based persistence on Linux (T1053.003), LSASS access indicative of credential dumping (T1003.001), suspicious child-process spawning from Office/script interpreters (T1204/T1059), archive/self-deletion behavior (T1070.004), and outbound connection to a non-simulated/unexpected port pattern as a weak C2 signal (T1071).
- **FR-8.3**: Each technique tag in the report includes: technique ID + name, the specific normalized event(s) that triggered it, and a confidence label (`high`/`medium`/`low`) based on how specific the rule is.
- **FR-8.4**: Rules are defined in a human-readable, hot-reloadable config format (YAML), not hardcoded in Python, so the ruleset can grow without code changes.

### 4.9 Reporting

- **FR-9.1**: Every completed job produces a canonical JSON report (schema in §6.2) — this is the source of truth; HTML/PDF are rendered views of it.
- **FR-9.2**: Report includes: sample metadata & hashes, static analysis summary, verdict + score (0–100, derived from a weighted combination of YARA hits, entropy/packing flags, ATT&CK technique count/severity, and network IOC risk — exact weighting documented in an appendix config file, tunable by the operator), full ATT&CK technique matrix (rendered as a heatmap against the standard ATT&CK matrix layout), IOC list (hashes, domains, IPs, dropped files), and a timeline view of key events.
- **FR-9.3**: Reports are exportable as JSON, PDF, and STIX 2.1 bundle (stretch goal, Phase 6) for interoperability with other tooling.

### 4.10 Dashboard

- **FR-10.1**: Sample submission form (file or URL) with OS override and execution-time override.
- **FR-10.2**: Live job status view (queued → provisioning → detonating → analyzing → complete/failed) with a progress indicator.
- **FR-10.3**: Report browser: searchable/filterable list of past reports (by hash, verdict score, date, technique).
- **FR-10.4**: Aggregate technique heatmap view across the whole sample corpus (this is a strong portfolio-demo visual — "here are the 50 samples I've run and the technique distribution across them").
- **FR-10.5**: Single-report detail view: tabs for Overview / Static / Behavioral timeline / Network / ATT&CK matrix / IOCs / Raw artifacts download.

---

## 5. Non-Functional Requirements

| Category | Requirement |
|---|---|
| **Isolation safety** | Under no circumstances may guest network traffic reach anything beyond the host-controlled simulated network. This is the single hard invariant of the entire system and must be enforced at the hypervisor network layer (libvirt isolated network definition), not merely by application-layer configuration. |
| **Idempotency** | Every job must be safely retryable; a crashed job must never leave a guest VM in a non-reverted state. |
| **Auditability** | Every action the orchestrator takes on a guest (revert, boot, inject, execute, collect, revert) is logged with timestamps to an append-only audit log, independent of the job's own report. |
| **Performance** | A single detonation job (Windows, 180s execution window) should complete end-to-end (queue → report) in under 6 minutes on reasonable host hardware (16+ core, 32GB+ RAM, SSD, nested virtualization enabled). |
| **Scalability** | Guest pool size and worker concurrency are both configurable; system should support running 2–4 guests concurrently on a single well-specced host. |
| **Extensibility** | Adding a new ATT&CK detection rule must require only a YAML edit, no code change. Adding a new static-analysis check should be a plugin-style addition, not a modification of core orchestration code. |
| **Security of the platform itself** | The dashboard and API must require authentication (even single-operator deployments should not run the API unauthenticated on a non-localhost interface); uploaded samples are never executed anywhere except inside the isolated guest; the API/dashboard host itself never mounts or opens sample files directly. |
| **Data handling** | Raw sample bytes and all captured artifacts are stored only in the designated object store, access-controlled, and never logged in plaintext to general application logs. |

---

## 6. Data Model

### 6.1 Canonical Normalized Event Schema (JSON)

```json
{
  "event_id": "uuid",
  "job_id": "uuid",
  "timestamp": "ISO8601 with milliseconds",
  "source_os": "windows | linux",
  "event_type": "process_create | process_exit | file_write | file_delete | registry_set | network_connect | image_load | module_load | credential_access_attempt",
  "process": {
    "pid": "int",
    "ppid": "int",
    "name": "string",
    "command_line": "string",
    "user": "string",
    "hashes": { "sha256": "string" }
  },
  "detail": {
    "//": "event_type-specific payload, e.g. target path for file events, remote ip/port for network events, key/value for registry events"
  },
  "raw_source_ref": "string (original EVTX record ID or eBPF event ID, for drill-down)"
}
```

### 6.2 Canonical Report Schema (top-level JSON)

```json
{
  "report_id": "uuid",
  "sample": {
    "sha256": "string", "md5": "string", "sha1": "string",
    "file_type": "string", "size_bytes": "int", "submitted_at": "ISO8601"
  },
  "job": {
    "guest_os": "windows | linux",
    "execution_seconds": "int",
    "status": "complete | failed",
    "started_at": "ISO8601", "completed_at": "ISO8601"
  },
  "static_analysis": {
    "entropy": "float", "packed_suspected": "bool",
    "yara_matches": ["string"], "pe_or_elf_metadata": {}
  },
  "verdict": { "score": "int 0-100", "label": "benign | suspicious | malicious", "scoring_breakdown": {} },
  "attck_techniques": [
    { "technique_id": "T1055", "name": "Process Injection", "confidence": "high", "triggering_event_ids": ["uuid"] }
  ],
  "iocs": { "domains": [], "ips": [], "dropped_file_hashes": [], "urls": [] },
  "network": { "pcap_artifact_ref": "string", "suricata_alerts": [] },
  "timeline": [ "array of normalized events, time-ordered" ],
  "artifacts": { "memory_dump_ref": "string", "screenshot_ref": "string", "dropped_files_refs": [] }
}
```

### 6.3 Database Tables (PostgreSQL, minimum set)

- `samples` (sha256 PK, first_seen, file_type, size, static_analysis_json)
- `jobs` (id PK, sample_sha256 FK, guest_os, status, timestamps, worker_id)
- `reports` (id PK, job_id FK, report_json, verdict_score, created_at)
- `attck_technique_index` (report_id FK, technique_id, confidence) — normalized out for fast heatmap queries
- `audit_log` (id PK, job_id FK, action, timestamp, detail)

---

## 7. API Specification (v1, representative endpoints)

```
POST   /api/v1/samples                  Upload a file for analysis
POST   /api/v1/samples/url              Submit a URL for analysis
GET    /api/v1/samples/{sha256}         Get sample metadata + static analysis
POST   /api/v1/jobs                     Create a detonation job for an existing sample
GET    /api/v1/jobs/{job_id}            Poll job status
GET    /api/v1/reports/{report_id}      Get full report JSON
GET    /api/v1/reports/{report_id}/pdf  Get rendered PDF report
GET    /api/v1/reports?technique=T1055  Search/filter reports
GET    /api/v1/stats/heatmap            Aggregate ATT&CK technique heatmap across all reports
POST   /api/v1/auth/login               Session auth (JWT or session cookie)
```

All endpoints except `/auth/login` require authentication. Rate limiting applied to `/samples` upload endpoints.

---

## 8. Technology Stack (final)

| Layer | Choice | Rationale |
|---|---|---|
| Orchestration language | Python 3.12 | Best ecosystem for security tooling (pefile, yara-python, volatility3, scapy) |
| Hypervisor | KVM/QEMU via libvirt | Free, scriptable, supports both Windows and Linux guests, nested-virt friendly |
| API framework | FastAPI | Async-friendly, auto OpenAPI docs, good for an agent to scaffold quickly |
| Job queue | Redis + RQ | Simpler operational model than Celery for a solo-operator project; upgrade path to Celery documented but not required |
| Database | PostgreSQL | Relational integrity for job/report relationships, JSONB support for report blobs |
| Object storage | Local filesystem (MinIO optional upgrade) | Keeps v1 simple; MinIO documented as a drop-in swap for a more "production" story |
| Windows telemetry | Sysmon + EVTX export | Industry-standard, well-documented event schema |
| Linux telemetry | eBPF (via `bcc` or `libbpf-bootstrap`), fallback `auditd` | eBPF is the more resume-impressive and modern choice |
| Network simulation | INetSim (Linux gateway) / FakeNet-NG (Windows-hosted alt.) | Both are established, purpose-built tools for this exact problem |
| IDS | Suricata | Standard, YAML-configurable, ET Open ruleset available free |
| Static analysis | `pefile`, `LIEF`, `yara-python` | Standard Python malware-analysis tooling |
| Memory forensics | Volatility3 | De facto standard |
| Frontend | React + TypeScript, Tailwind, Recharts (for heatmap/timeline viz) | Matches the frontend-design conventions already used elsewhere in this environment |
| Report rendering | WeasyPrint or headless-Chromium HTML→PDF | Simple HTML template → PDF pipeline |

---

## 9. Explicitly Deferred / Out of Scope for v1

- Machine-learning-based classification (deferred; rule-based ATT&CK mapping ships first, ML enrichment is a documented future-work section).
- Browser-based/interactive URL detonation (headless fetch only in v1).
- Kernel-level anti-anti-VM countermeasures (documented as a known limitation).
- Multi-tenant access control / RBAC beyond a single operator account.
- Distributed multi-host guest pools (single-host only in v1).
- Automatic YARA/Suricata rule authoring from observed samples (manual curation only in v1).

---

## 10. Phased Delivery Plan

| Phase | Weeks | Deliverable | Demoable outcome |
|---|---|---|---|
| 1. Foundation | 1–3 | Static analysis module, upload API, DB schema, job stub pipeline | Upload a file, get a static-analysis-only report |
| 2. Isolation & detonation | 3–6 | libvirt orchestration, golden snapshots for Windows + Linux guests, revert/boot/inject/collect cycle | Detonate a benign test binary, confirm clean VM revert every time |
| 3. Behavioral instrumentation | 6–10 | Sysmon/ETW pipeline, eBPF/auditd pipeline, normalization schema implemented | Same normalized JSON timeline produced from both a Windows and Linux test sample |
| 4. Network analysis | 10–12 | pcap capture, INetSim/FakeNet-NG integration, Suricata, IOC extraction | Report shows simulated C2 callback captured and flagged |
| 5. ATT&CK mapping + reporting | 12–15 | Rule engine, YAML ruleset, verdict scoring, full report schema, PDF export | Full end-to-end report with technique matrix for a real (test) sample |
| 6. Dashboard & polish | 15+ | React dashboard, technique heatmap, historical browsing, write-up/README | Fully clickable demo + portfolio blog post |

---

## 11. Testing Strategy

- **Unit tests**: static analysis parsers, normalization schema converters, ATT&CK rule matcher — all pure-function-testable without needing live VMs.
- **Integration tests**: orchestrator lifecycle tested against a lightweight Linux guest first (faster boot than Windows) using EICAR and small benign test binaries.
- **Soak test**: run 20 consecutive jobs and assert (a) every guest is reverted to golden snapshot state each time (verified via a checksum of a canary file inside the guest), (b) no orphaned VM processes remain, (c) system recovers cleanly from at least one injected failure (e.g., forcibly kill a guest mid-job).
- **Safety test**: explicitly attempt to reach the real internet from inside a guest during a test job and assert the isolated network configuration blocks it — this test should be part of CI/pre-deployment checklist, not optional.

---

## 12. Risks & Mitigations

| Risk | Mitigation |
|---|---|
| Guest network isolation misconfigured, sample reaches real internet | Hard invariant enforced at libvirt network definition + automated safety test (§11) run before every deployment |
| Windows guest licensing/activation friction | Use Windows evaluation/dev VM images intended for this exact test purpose; document license terms in README |
| eBPF kernel compatibility issues across host kernel versions | Pin a specific tested guest kernel version in the golden image; document the tested version explicitly |
| Scope creep given "months" timeline | Phased plan (§10) has a working demoable artifact at the end of every phase — never a "big bang" integration |
| Operator accidentally treats this as production-grade / internet-facing | NFR table explicitly requires auth + localhost-only default binding; README must state single-operator/lab-use intent |

---

## 13. Glossary

- **Golden snapshot**: The clean, known-good VM state captured immediately after OS + agent + telemetry tooling installation, to which every job reverts before and after execution.
- **Normalized event**: A telemetry event converted from its OS-native format (EVTX, eBPF JSON) into Sandframe's canonical schema (§6.1).
- **ATT&CK technique**: A named adversary behavior pattern from the MITRE ATT&CK knowledge base, used here as the classification taxonomy for observed sample behavior.
- **IOC**: Indicator of Compromise — a concrete artifact (hash, domain, IP, filename) associated with observed malicious activity.

---

*End of document. This PRD is intended to fully specify system behavior; an implementing agent should treat any unspecified low-level detail (exact module layout, variable naming, specific library function calls) as an implementation choice to be made consistently with the architecture and conventions described above.*
