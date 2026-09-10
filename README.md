# Sandframe — Automated Malware Analysis & Detonation Sandbox

[![React](https://img.shields.io/badge/React-18.3-61DAFB?style=flat-square&logo=react&logoColor=black)](https://reactjs.org)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.6-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://typescriptlang.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20v14-red?style=flat-square)](https://attack.mitre.org)
[![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

**Sandframe** is an enterprise-grade, self-hosted automated malware analysis and detonation sandbox platform. Built for SOC analysts, incident response teams, and security researchers, Sandframe provides safe, isolated dynamic detonation of untrusted binaries and URLs alongside deep multi-engine static analysis, cross-platform behavioral event normalization, automated **MITRE ATT&CK Matrix** mapping, and explainable threat scoring wrapped in a cyber-glass interface.

> **Disclaimer**: Sandframe is defensive security research tooling designed to run in controlled, isolated environments. It contains zero live malware samples.

---

## Key Capabilities & Hardening Highlights

### 1. Dual Analysis Pathways with Detonation Gating
- **Strict Executability Gating**: Files undergo deep magic byte and structural inspection. Non-executable files (e.g., `.txt`, `.md`, `.pdf`, plain text) are safely processed via **Static Analysis Only**, preventing fabricated dynamic execution narratives or simulated guest telemetry.
- **Dynamic Detonation Pipeline**: Executables (`.exe`, `.dll`, `.sys`, ELF, scripts) are routed to isolated guest environments for full behavioral observation.

### 2. Authentic Cryptographic & Fuzzy Hashing
- **Cryptographic Hashing**: Computes MD5, SHA-1, and SHA-256 digests.
- **Resilient SSDEEP Implementation**: Computes Context Triggered Piecewise Hashing (CTPH) using the native `ssdeep` C extension when present, with an automated pure-Python rolling hash fallback to guarantee authentic fuzzy hash generation without silent failures.

### 3. Authenticode / Codesign Chain Verification
- **Anti-Bypass Cryptographic Validation**: Gated behind OS-level chain validation (`signtool verify /pa` or PowerShell `Get-AuthenticodeSignature`).
- **Zero Self-Signed Spoofing**: Untrusted or self-signed certificates with forged subject names (e.g. "Google LLC" or "Microsoft Corporation") never receive trusted publisher status or score suppression. Genuine chain-verified binaries from known trusted authorities receive calibrated score suppression (-40 pts).

### 4. Explainable, Structural Risk Scoring
- Deterministic, transparent scoring model based solely on structural evidence:
  - **YARA Rule Detections**: 15 pts per match (capped at 40 pts)
  - **High-Entropy / Binary Packing**: 10 pts (PE/ELF section entropy > 7.2)
  - **MITRE ATT&CK Techniques**: 3–12 pts scaled by confidence (capped at 50 pts)
  - **Suspicious Network IOCs**: 5 pts per unique malicious C2 domain/IP (capped at 30 pts)
  - **Suricata IDS Alerts**: 5–10 pts scaled by alert severity (capped at 25 pts)
  - **Trusted Signature Suppression**: -40 pts when cryptographic trust is confirmed
- Categorized verdicts: **Benign** (0–30), **Suspicious** (31–70), and **Malicious** (71–100).

### 5. MITRE ATT&CK Matrix Alignment
- Normalized behavioral events are evaluated against detection signatures mapping to **MITRE ATT&CK v14** tactics and techniques (e.g., `T1055` Process Injection, `T1547.001` Registry Persistence, `T1003.001` LSASS Credential Dumping, `T1071` Application Layer C2).
- Detected techniques populate real-time signal badges on the dashboard, ATT&CK heatmaps, and detailed forensic reports.

### 6. Cyber-Glass Interface & UX Integrity
- **Dual-Theme Glassmorphism**: High-performance theme engine supporting Dark Slate (`#111a26`) and Pastel Sky Blue (`#B4CDDD`) with SVG circuit traces and backdrop filters.
- **Mathematically Accurate Metrics**: Corpus verdict distribution calculations use the **Largest Remainder Method (Hare-Niemeyer)**, guaranteeing that distribution percentages always sum to exactly 100%.
- **Forensic Detail Suite**: Interactive process execution trees, timeline visualizers, network PCAP inspection, Suricata alert timelines, and multi-format report exports (JSON, HTML, PDF).

---

## System Architecture

```
                               ┌─────────────────────────────────────────┐
                               │       Sandframe Cyber-Glass UI          │
                               │   (React 18 + TypeScript + Vite)        │
                               └────────────────────┬────────────────────┘
                                                    │ HTTP / REST / WebSocket
                               ┌────────────────────▼────────────────────┐
                               │          FastAPI Gateway API            │
                               │    (Auth, Submissions, Job Polling)     │
                               └────────────────────┬────────────────────┘
                                                    │
             ┌──────────────────────────────────────┼──────────────────────────────────────┐
             │                                      │                                      │
┌────────────▼────────────┐            ┌────────────▼────────────┐            ┌────────────▼────────────┐
│  Static Analysis Engine │            │   Asynchronous Worker   │            │   Reporting & Scorer    │
│  - PE / ELF Inspection  │            │   - Job Queue Dispatch  │            │   - MITRE ATT&CK Matrix │
│  - Shannon Section Ent. │            │   - Detonation Routing  │            │   - Structural Scorer   │
│  - YARA Pattern Matcher │            └────────────┬────────────┘            │   - PDF/HTML Generator  │
│  - SSDEEP & Hashes      │                         │                         └─────────────────────────┘
│  - Authenticode Check   │                         │
└─────────────────────────┘            ┌────────────▼────────────┐
                                       │ Hypervisor Orchestrator │
                                       │ (KVM/QEMU libvirt/Mock) │
                                       └────────────┬────────────┘
                                                    │
                      ┌─────────────────────────────┴─────────────────────────────┐
                      │                                                           │
        ┌─────────────▼─────────────┐                               ┌─────────────▼─────────────┐
        │     Windows Guest VM      │                               │      Linux Guest VM       │
        │ Sysmon Event Tracing (ETW)│                               │    eBPF / Auditd Traces   │
        └─────────────┬─────────────┘                               └─────────────┬─────────────┘
                      │                                                           │
                      └─────────────────────────────┬─────────────────────────────┘
                                                    │ Raw In-Guest Events
                                       ┌────────────▼────────────┐
                                       │ Canonical Normalizer    │
                                       │ (Unified Schema Model)  │
                                       └─────────────────────────┘
```

---

## Authentication & Credentials

Sandframe ships with role-based access control enabled:

| Credential Field | Value |
| :--- | :--- |
| **Default Username** | `admin` |
| **Default Password** | `sandframe` |
| **Auth Scheme** | OAuth2 Bearer / JWT Token |

---

## REST API Reference

The FastAPI backend provides full OpenAPI / Swagger documentation at `http://localhost:8000/docs`.

### Authentication
- `POST /api/v1/auth/login`: Authenticate operator credentials and receive JWT access token.
- `GET /api/v1/auth/me`: Retrieve current authenticated session identity.

### Sample Management & Submission
- `POST /api/v1/samples/`: Upload a file for analysis. Computes hashes, verifies file type, and queues the sample.
- `GET /api/v1/samples/`: List all ingested samples.
- `GET /api/v1/samples/{id}`: Retrieve sample metadata and file attributes.

### Analysis Jobs
- `POST /api/v1/jobs/`: Create an analysis job for a sample with target OS and timeout parameters.
- `GET /api/v1/jobs/`: Query all active and completed detonation jobs.
- `GET /api/v1/jobs/{id}`: Poll job status (`queued`, `running`, `completed`, `failed`).

### Forensic Reports & Intelligence
- `GET /api/v1/reports/`: Retrieve summaries of all generated reports including detected `technique_ids`.
- `GET /api/v1/reports/{id}`: Retrieve comprehensive JSON forensic report.
- `GET /api/v1/reports/{id}/html`: Download interactive HTML report.
- `GET /api/v1/reports/{id}/pdf`: Download styled executive PDF report.
- `GET /api/v1/reports/{id}/pcap`: Export captured network traffic PCAP file.

### Platform Settings & Statistics
- `GET /api/v1/stats/overview`: Aggregate sandbox metrics, verdict distribution, and queue health.
- `GET /api/v1/settings/`: Retrieve orchestrator mode, hypervisor profiles, and timeouts.
- `POST /api/v1/settings/`: Update sandbox execution settings and engine profiles.

---

## Directory Structure

```
Sandframe/
├── backend/                               # Python FastAPI Core
│   ├── sandframe/
│   │   ├── analysis/                      # Static analysis, file type gating, YARA, SSDEEP
│   │   │   ├── file_type.py               # Detonation gate (is_detonatable) & magic bytes
│   │   │   ├── static_analyzer.py         # PE/ELF parsing, CTPH SSDEEP, Authenticode check
│   │   │   └── yara_scanner.py            # YARA multi-ruleset scanning
│   │   ├── api/                           # FastAPI route controllers
│   │   │   ├── auth.py                    # Authentication & token issuing
│   │   │   ├── jobs.py                    # Analysis job dispatch & eager loading
│   │   │   ├── reports.py                 # Report queries, HTML/PDF/PCAP downloads
│   │   │   ├── samples.py                 # File upload & cryptographic hashing
│   │   │   └── settings.py                # Hypervisor & orchestrator settings
│   │   ├── models/                        # SQLAlchemy ORM models (Sample, Job, Report)
│   │   ├── normalization/                 # Sysmon ETW & eBPF event parsers
│   │   ├── orchestrator/                  # VM lifecycle manager & MockOrchestrator
│   │   ├── reporting/                     # Scorer, MITRE ATT&CK mapper, PDF renderer
│   │   │   ├── scorer.py                  # Structural scoring & Authenticode suppression
│   │   │   ├── generator.py               # Canonical report compiler
│   │   │   └── templates/                 # Jinja2 forensic report templates
│   │   ├── worker.py                      # Async execution & detonation pipeline
│   │   └── main.py                        # FastAPI application entrypoint
│   └── tests/                             # Pytest automated test suite
│       ├── test_e2e.py                    # End-to-end Windows/Linux detonation tests
│       └── test_engine.py                 # File routing, SSDEEP, and scoring tests
├── malware-analysis-sandbox/              # React Cyber-Glass Web Application
│   ├── client/
│   │   ├── src/
│   │   │   ├── components/                # CircuitBackground, Topbar, Sidebar, StatCards
│   │   │   ├── contexts/                  # ThemeContext (Dark Slate & Pastel Sky Blue)
│   │   │   ├── lib/
│   │   │   │   └── api.ts                 # Typed API client & data mappers
│   │   │   ├── pages/                     # Dashboard, Detonation, Reports, Heatmap, Settings
│   │   │   ├── index.css                  # Cyber-glass design system & theme variables
│   │   │   └── App.tsx                    # Root application router
│   │   └── index.html                     # Frontend entrypoint
│   ├── package.json                       # Node dependencies & build scripts
│   └── vite.config.ts                     # Vite bundler & API proxy config
├── docker-compose.yml                     # Container orchestration definition
├── LICENSE                                # MIT License
└── README.md                              # Project documentation
```

---

## Quick Start & Installation

### Prerequisites
- **Node.js**: `v18+` and `npm`
- **Python**: `v3.11+`
- **Git**

---

### Step 1: Clone the Repository
```bash
git clone https://github.com/exsploiter/Sandframe.git
cd Sandframe
```

---

### Step 2: Set Up & Start the Backend

1. Navigate to the backend directory:
   ```bash
   cd backend
   ```

2. Create and activate a Python virtual environment:
   ```bash
   python -m venv venv
   # On Windows:
   .\venv\Scripts\activate
   # On Linux/macOS:
   source venv/bin/activate
   ```

3. Install required Python packages:
   ```bash
   pip install -r requirements.txt
   ```

4. Run database migrations and start the FastAPI service:
   ```bash
   python -m uvicorn sandframe.main:app --host 127.0.0.1 --port 8000 --reload
   ```
   The backend API will be available at `http://127.0.0.1:8000`.

---

### Step 3: Set Up & Start the Frontend

1. Open a new terminal and navigate to the web client:
   ```bash
   cd Sandframe/malware-analysis-sandbox
   ```

2. Install dependencies:
   ```bash
   npm install
   ```

3. Start the development server:
   ```bash
   npm run dev
   ```
4. Open `http://localhost:3000` in your web browser. Log in with:
   - **Username**: `admin`
   - **Password**: `sandframe`

---

## Running Verification Tests

### Automated Backend Tests
Run the pytest test suite to verify file type routing, SSDEEP fuzzy hash generation, scoring logic, and end-to-end analysis pipelines:
```bash
cd Sandframe/backend
python -m pytest tests/ -v
```

### Frontend Typecheck & Production Build
Verify TypeScript compilation and bundle packaging:
```bash
cd Sandframe/malware-analysis-sandbox
npm run build
```

---

## License

Sandframe is licensed under the [MIT License](LICENSE).
