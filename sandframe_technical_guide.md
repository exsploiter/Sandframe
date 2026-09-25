# Sandframe — Comprehensive Technical Architecture & Interview Guide

This document provides a complete, deep-dive technical overview of **Sandframe**, an enterprise-grade, self-hosted automated malware analysis and detonation sandbox platform. It covers system components, execution flow, threat detection rules, scoring logic, frontend-backend API integration, forensic capabilities, and technical interview Q&As.

---

## 1. System Architecture Overview

Sandframe uses a decoupled, defense-in-depth architecture split between a **Python 3.11+ FastAPI backend** and a **React 18/19 + TypeScript Cyber-Glass frontend**.

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                          Sandframe Cyber-Glass Web UI                           │
│                      (React 18/19 + TypeScript + TailwindCSS)                   │
└────────────────────────────────────────┬────────────────────────────────────────┘
                                         │ REST API / JWT Bearer Tokens
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────────┐
│                              FastAPI Gateway API                                │
│        (/api/v1/auth, /samples, /jobs, /reports, /stats, /settings)             │
└──────┬─────────────────────────────────┬─────────────────────────────────┬──────┘
       │                                 │                                 │
       ▼                                 ▼                                 ▼
┌──────────────┐                 ┌──────────────┐                 ┌──────────────┐
│   Static     │                 │ Asynchronous │                 │ Verdict &    │
│  Analysis    │                 │    Worker    │                 │ ATT&CK Mapper│
│  - Magic/Ext │                 │  - Job Queue │                 │ - 0-100 Score│
│  - PE / ELF  │                 │  - VM Router │                 │ - Rules Engine│
│  - SSDEEP    │                 └──────┬───────┘                 │ - PDF/HTML   │
│  - YARA      │                        │                         └──────────────┘
└──────────────┘                        ▼
                         ┌──────────────────────────────┐
                         │   Hypervisor Orchestrator    │
                         │ (KVM / QEMU / libvirt / Mock)│
                         └──────────────┬───────────────┘
                                        │
                 ┌──────────────────────┴──────────────────────┐
                 ▼                                             ▼
  ┌─────────────────────────────┐               ┌─────────────────────────────┐
  │      Windows Guest VM       │               │       Linux Guest VM        │
  │ (Sysmon ETW Event Tracing)  │               │    (eBPF / Auditd Tracing)  │
  └──────────────┬──────────────┘               └──────────────┬──────────────┘
                 │                                             │
                 └──────────────────────┬──────────────────────┘
                                        │ Raw Events
                                        ▼
                         ┌──────────────────────────────┐
                         │     Canonical Normalizer     │
                         │   (Unified Event Schema)     │
                         └──────────────────────────────┘
```

---

## 2. Technology Stack Breakdown

| Layer | Technology | Purpose & Implementation Details |
| :--- | :--- | :--- |
| **Frontend Framework** | React 18 / 19 + TypeScript 5.6 | Single-Page Application (SPA) built with Vite 7 / 5. |
| **Frontend Styling** | TailwindCSS v4 + Vanilla CSS | Custom **Cyber-Glass Design System** supporting Dark Slate (`#111a26`) and Pastel Sky Blue (`#B4CDDD`) with backdrop glassmorphism and SVG circuit traces. |
| **Client Routing** | `wouter` | Lightweight, hook-based client-side routing. |
| **Client Hashing** | Web Crypto API + `spark-md5` | Computes real SHA-256, SHA-1, RFC 1321 MD5, and custom CTPH SSDEEP hashes directly in the browser for instant validation. |
| **Backend Gateway** | FastAPI + Uvicorn | Async ASGI server handling intake, JWT auth, report generation, and status polling. |
| **Database & ORM** | SQLAlchemy 2.0 + SQLite/PostgreSQL | Async ORM mapping for Samples, Jobs, Reports, and Users. Migrations managed by Alembic. |
| **Static Analyzers** | `pefile`, `lief`, `yara-python` | Deep structural PE32/PE32+ and ELF header inspection, section entropy calculations, and YARA multi-ruleset scanning. |
| **Codesign Validation**| `signtool.exe` / PowerShell | Cryptographic Authenticode chain verification (`signtool verify /pa`). |
| **Fuzzy Hashing** | `ssdeep` C-ext + Python Fallback | Context Triggered Piecewise Hashing (Spamsum rolling window + FNV-1a block hash) for similarity matching. |
| **Orchestrator** | `libvirt-python` / `MockOrchestrator` | Manages guest VM snapshot reverts, sample injection, execution timeout, and telemetry retrieval. |

---

## 3. Dual-Path Analysis & Detonation Gating

Sandframe enforces **Strict Executability Gating** (`sandframe.analysis.file_type.is_detonatable`) to prevent resource waste and fake execution timelines.

### Gating Logic Flow

1. **Magic Byte Inspection (`detect_file_type`)**:
   - `0x4D 0x5A` (`MZ`) → PE Executable (Windows PE32 / PE32+).
   - `0x7F 0x45 0x4C 0x46` (`\x7fELF`) → ELF Executable (Linux).
   - `0x50 0x4B 0x03 0x04` (`PK\x03\x04`) → ZIP Archive.
   - `0xD0 0xCF 0x11 0xE0` → Microsoft Office OLE2 Document.
   - `%PDF` → PDF Document.
   - `#!` → Shell/Script (Linux).

2. **Detonation Routing Rules**:
   - **Executables & Scripts**: PE, ELF, `.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.sh` → Sent to **In-Guest Orchestrated Detonation** (VM execution in Windows/Sysmon or Linux/eBPF).
   - **Archives**: Recursively scanned. If the ZIP contains nested executables (e.g. `.exe`, `.dll`), it is detonatable. If encrypted or containing only safe text/media, detonation is skipped.
   - **Static Non-Executables**: `.txt`, `.md`, `.json`, `.csv`, `.pdf`, `.png`, `.jpg`, `.mp3` → Processed via **Static Analysis Only**. Zero VM execution occurs, preventing hallucinated process trees.

3. **Extension Spoofing & Masquerading Detection (`detect_extension_spoofing`)**:
   - **Type Mismatch**: Declared `.exe` / `.dll` extension without PE/ELF magic bytes.
   - **Critical Masquerading**: File has a benign extension (e.g., `invoice.pdf`, `photo.png`, `readme.txt`) but header magic bytes reveal `MZ` (PE executable).
   - **Penalty**: Immediately flags T1036 (Masquerading), forces Threat Score to 80+ (Malicious), and alerts the analyst.

---

## 4. Deterministic Risk Scoring Model

Sandframe computes an explainable **Threat Score (0 to 100)** derived strictly from binary structure, behaviors, and cryptographic evidence (`sandframe.reporting.scorer.compute_verdict`).

$$\text{Raw Score} = \min\left(S_{\text{YARA}} + S_{\text{Packing}} + S_{\text{ATT\&CK}} + S_{\text{Network}} + S_{\text{Suricata}}, 100\right)$$

$$\text{Final Score} = \max\left(0, \text{Raw Score} - \Delta_{\text{Codesign}}\right)$$

### Scoring Component Weights

| Feature / Signal | Weight Calculation | Cap | Description |
| :--- | :--- | :--- | :--- |
| **YARA Matches** | +15 pts per rule hit | 40 pts | Pattern match against known malware signatures. |
| **High Entropy / Packing** | +10 pts if Entropy > 7.2 | 10 pts | Applies to PE/ELF binaries and scripts (excluded for archives). |
| **MITRE ATT&CK Techniques** | High = +12 pts, Medium = +7 pts, Low = +3 pts | 50 pts | Behavioral signals mapped from Sysmon/eBPF telemetry. |
| **Suspicious Network IOCs** | +5 pts per unique C2 Domain/IP | 30 pts | Malicious outbound connections or DNS queries. |
| **Suricata IDS Alerts** | High (Sev 1) = +10 pts, Med/Low = +5 pts | 25 pts | In-line IDS signature detections. |
| **Authenticode Suppression** | -40 pts (Known Publisher) / -20 pts (Unknown Signer) | N/A | **Gated by `signtool verify /pa` exit code 0.** |

### Authenticode Suppression Hardening
> [!IMPORTANT]
> **Anti-Bypass Security Gate**: The subject string (e.g. "Microsoft Corporation") is **NEVER** used to validate signature trust. Code suppression is applied **ONLY** if OS-level `signtool verify /pa` returns Exit Code 0 (cryptographic root trust confirmed). Self-signed malware with forged CN strings will fail `signtool /pa` and receive **zero** score suppression.

### Verdict Classifications
- **Benign**: 0 – 30 pts
- **Suspicious**: 31 – 70 pts
- **Malicious**: 71 – 100 pts

---

## 5. MITRE ATT&CK Engine & Event Normalization

1. **Event Parsing (`sandframe.normalization`)**:
   - **Windows Sysmon ETW**: Translates Event IDs (Event 1: Process Creation, Event 3: Network Connection, Event 7: Image Loaded, Event 8: CreateRemoteThread, Event 10: ProcessAccess LSASS, Event 11: FileCreate) into canonical `NormalizedEvent` objects.
   - **Linux eBPF / Auditd**: Translates `execve`, `connect`, `ptrace`, and `sys_enter` hooks.

2. **Rules Evaluation (`sandframe.attck.engine`)**:
   - Evaluates normalized events against YAML detection rules.
   - Supports dot-notation field queries (`process.command_line`, `target.file_path`) with operators: `equals`, `contains`, `regex`, `in`, `gt`, `not_equals`.
   - Deduplicates technique IDs and ranks confidence levels (`high`, `medium`, `low`).

### Key Mapped Techniques
- **`T1055` (Process Injection)**: Detects `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, or Sysmon Event 8/10.
- **`T1547.001` (Registry Run Keys)**: Detects persistence writes under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
- **`T1003.001` (LSASS Credential Dumping)**: Detects process access requesting `0x1F0FFF` rights on `lsass.exe`.
- **`T1027` (Obfuscated Files/Information)**: High section entropy (> 7.2) or base64-encoded PowerShell `-Enc`.
- **`T1071.001` (Application Layer C2)**: Outbound HTTP/HTTPS traffic to untrusted external IPs.

---

## 6. REST API Specification & Endpoint Map

The FastAPI backend exposes standard REST endpoints under `/api/v1`:

```
POST /api/v1/auth/login        → Authenticate & obtain JWT Access Token
GET  /api/v1/auth/me           → Retrieve authenticated user session identity
POST /api/v1/samples/          → Upload sample file & compute cryptographic hashes
GET  /api/v1/samples/          → List all ingested samples
GET  /api/v1/samples/{sha256}  → Retrieve sample metadata & file attributes
POST /api/v1/jobs/             → Submit analysis job (Sample SHA256, Target OS, Timeout)
GET  /api/v1/jobs/             → Query active & historical jobs
GET  /api/v1/jobs/{id}         → Poll job status (queued, running, completed, failed)
GET  /api/v1/reports/          → Summary list of generated reports & techniques
GET  /api/v1/reports/{id}      → Full JSON forensic report
GET  /api/v1/reports/{id}/html → Download styled interactive HTML report
GET  /api/v1/reports/{id}/pdf  → Export executive PDF report
GET  /api/v1/reports/{id}/pcap → Export raw PCAP network capture file
GET  /api/v1/stats/overview    → Sandbox metrics & Hare-Niemeyer verdict distribution
GET  /api/v1/settings/         → Query orchestrator mode & VM pool configuration
POST /api/v1/settings/         → Update sandbox hypervisor settings
```

---

## 7. Frontend Architecture & Client-Side Resilience

- **Vite Proxy (`vite.config.ts`)**: Development server maps `/api` to `http://127.0.0.1:8000`.
- **Hybrid Client Engine (`client/src/lib/api.ts`)**: If the backend API is unreachable, the frontend seamlessly fails over to an in-browser Web Crypto API + TypeScript analysis engine, ensuring the UI remains 100% interactive for offline analysis.
- **Hare-Niemeyer Metric Precision**:
  To prevent percentage rounding errors (e.g. 33.3% + 33.3% + 33.3% = 99.9%), Sandframe implements the **Largest Remainder Method (Hare-Niemeyer quota)**, ensuring verdict distribution percentages on the dashboard always sum to exactly 100.0%.

---

## 8. Technical Interview Q&A Cheatsheet

### Q1: How does Sandframe prevent signed malware from bypassing detection?
**Answer**: Many sandbox solutions naively suppress threat scores if a binary signature has a trusted subject (e.g. "Microsoft Corporation"). Attackers exploit this by using self-signed certificates with forged Subject strings. Sandframe enforces an OS-level security gate using `signtool verify /pa`. Subject strings are used *only* to select suppression magnitude (40 vs 20 pts) **after** `signtool` returns exit code 0 (valid root trust). A self-signed binary fails `signtool /pa` and receives **zero** suppression points.

### Q2: How do you handle non-executable files like `.txt` or `.png` submitted to the sandbox?
**Answer**: Sandframe runs a gating check (`is_detonatable`) prior to VM allocation. Plain text, markdown, static images, and non-macro documents bypass the hypervisor entirely and are processed via **Static Analysis Only**. This avoids wasting VM resources, prevents false execution timelines, and returns a clean BENIGN verdict (0/100). If an attacker renames `malware.exe` to `image.png`, magic byte inspection (`0x4D 0x5A`) catches the masquerading, flags T1036, skips VM execution, and assigns a high threat score.

### Q3: What is SSDEEP and why is it useful in malware analysis?
**Answer**: Cryptographic hashes (SHA-256, MD5) change completely if a single bit changes in a file (avalanche effect). **SSDEEP** is a Context-Triggered Piecewise Hash (CTPH) that calculates a rolling window hash (Spamsum) alongside block hashes (FNV-1a). It allows incident responders to compute fuzzy similarity percentages (via Levenshtein distance) between two binaries to detect recompiled, packed, or slightly modified malware variants.

### Q4: How is telemetry from Windows and Linux unified in your system?
**Answer**: Sandframe uses a canonical normalization layer (`NormalizedEvent`). On Windows, Sysmon ETW XML/JSON logs are parsed into standardized fields (`event_type`, `process.pid`, `process.command_line`, `network.destination_ip`). On Linux, eBPF tracepoints and Auditd logs are mapped to the same schema. The ATT&CK rules engine evaluates this single unified schema regardless of the underlying OS.

### Q5: How does the frontend handle backend downtime?
**Answer**: Sandframe uses a resilient client design. The frontend API module (`lib/api.ts`) attempts REST calls to `/api/v1`. If the network request fails or the backend is offline, it executes an in-browser analysis engine utilizing `crypto.subtle` for SHA-256/SHA-1, `spark-md5` for MD5, WebAssembly/TS for SSDEEP and magic byte detection, rendering the complete report directly inside the client UI.
