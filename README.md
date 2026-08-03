# 🛡️ Sandframe — Self-Hosted Automated Malware Sandbox

[![Python Version](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18-61DAFB?style=flat-square&logo=react&logoColor=black)](https://reactjs.org)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.2-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://typescriptlang.org)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20v14-red?style=flat-square)](https://attack.mitre.org)
[![License](https://img.shields.io/badge/License-MIT-blue.style=flat-square)](LICENSE)

**Sandframe** is a self-hosted, cross-platform (Windows + Linux) automated malware analysis sandbox. It detonates suspicious files or URLs inside isolated virtual machines, captures static properties, behavioral system telemetry, and network traffic, normalizes all activity into a unified OS-agnostic event schema, maps observed adversary behaviors to MITRE ATT&CK techniques, and produces scored threat analysis reports with extracted Indicators of Compromise (IOCs).

> **Disclaimer**: Sandframe is defensive security research tooling. It exists solely to observe and characterize existing malware samples in operator-controlled, isolated lab environments. It contains zero live malware samples.

---

## 📸 Dashboard Preview

- **Unified Threat Overview**: Real-time metrics for ingested samples, active detonation queues, threat risk scores, and classification distribution bars.
- **MITRE ATT&CK Heatmap**: Aggregate adversary technique distribution across sample runs.
- **Behavioral Timeline**: Searchable, filtered event stream of process creations, registry updates, file writes, and network connections.
- **IOC Extraction & PDF Export**: Instant extraction of domain names, IPs, dropped file hashes, and downloadable rendered PDF/HTML reports.

---

## 🏗️ Architecture & Technical Specs

```
┌──────────────┐     ┌───────────────┐     ┌────────────────────┐
│  Web Dashboard│────▶│   REST API     │────▶│   Job Queue (Redis) │
│  (React + TS) │◀────│   (FastAPI)    │◀────│   + Worker Pool     │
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
                                    │  (Sysmon + ETW)     │      │   (eBPF/auditd)     │
                                    └─────────┬─────────┘      └──────────┬─────────┘
                                              │                           │
                                    ┌─────────▼───────────────────────────▼─────────┐
                                    │        Virtual Network (isolated, host-only)    │
                                    │   INetSim/FakeNet-NG + tcpdump + Suricata/Zeek  │
                                    └───────────────────────┬─────────────────────────┘
                                                             │
                                                   ┌─────────▼─────────┐
                                                   │  Normalization &   │
                                                   │  ATT&CK Mapping    │
                                                   └─────────┬─────────┘
                                                             │
                                                   ┌─────────▼─────────┐
                                                   │  Report Generator  │
                                                   │  (JSON + HTML/PDF) │
                                                   └────────────────────┘
```

### Key Technical Capabilities
- **Static Analysis Engine**: PE32/PE32+/ELF header parsing (`pefile`, `LIEF`), Shannon entropy computation (> 7.2 packing detection), YARA rule scanner, MD5/SHA1/SHA256 hash generation, and magic-byte file type detection.
- **OS-Agnostic Event Normalization**: Canonical Pydantic event schema normalizing Windows Sysmon EVTX/JSON and Linux eBPF/auditd telemetry into a unified format.
- **Rule-Based ATT&CK Classifier**: Hot-reloadable YAML detection rules evaluating process injection (T1055), registry run key persistence (T1547.001), cron persistence (T1053.003), LSASS credential dumping (T1003.001), suspicious scripting interpreters (T1204/T1059), self-deletion (T1070.004), and C2 communication (T1071).
- **Hypervisor Lifecycle Orchestration**: Automated libvirt KVM/QEMU snapshot revert, VM boot, virtio sample injection, execution time-boxing, and clean state restoration. Includes a `MockOrchestrator` mode for local dev/demo deployments without KVM dependencies.
- **Weighted Verdict Scorer**: Tunable 0–100 risk score derived from weighted contributions across YARA hits, packing flags, ATT&CK technique severity, extracted IOC risk, and Suricata IDS signature alerts.

---

## 🚀 Quick Start

### Prerequisites
- **Python 3.11+**
- **Node.js 18+** & `npm`
- **Docker & Docker Compose** (Optional, for containerized stack)

---

### Option 1: Running Locally (Development Mode)

#### 1. Backend Setup
```bash
cd backend
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -e .

# Run FastAPI backend API server
python -m uvicorn sandframe.main:app --reload --port 8000
```
Backend API interactive documentation (Swagger) will be available at **`http://127.0.0.1:8000/docs`**.

#### 2. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```
Open **`http://localhost:5173`** in your browser.

**Default Login Credentials**:
- **Username**: `admin`
- **Password**: `sandframe`

---

### Option 2: Docker Compose Deployment

Spin up PostgreSQL, Redis, Backend API, and React Frontend in containers:
```bash
docker-compose up --build
```
Access the control dashboard at `http://localhost:5173`.

---

## 🧪 Testing Suite

Run backend unit and integration test suite:
```bash
cd backend
python -m pytest tests/ -v
```

Run frontend production build verification:
```bash
cd frontend
npm run build
```

---

## 📁 Repository Structure

```
Sandframe/
├── backend/
│   ├── sandframe/
│   │   ├── analysis/       # PE/ELF parsers, Shannon entropy, YARA scanner
│   │   ├── api/            # FastAPI routes (auth, samples, jobs, reports, stats)
│   │   ├── attck/          # Rule-based ATT&CK mapper & YAML rules
│   │   ├── models/         # SQLAlchemy ORM schemas
│   │   ├── normalization/  # Canonical event schema, Sysmon & eBPF parsers
│   │   ├── orchestrator/   # libvirt & mock VM lifecycle managers
│   │   ├── reporting/      # Verdict scorer, JSON & PDF report renderers
│   │   ├── config.py       # Configuration & env vars
│   │   ├── main.py         # FastAPI application entry point
│   │   └── worker.py       # End-to-end job execution pipeline
│   ├── tests/              # Unit & E2E integration test suite
│   ├── pyproject.toml
│   └── scoring_weights.yaml # Tunable verdict score weights
├── frontend/
│   ├── src/
│   │   ├── components/     # Layout, AttackMatrix, Timeline, FileUpload, etc.
│   │   ├── pages/          # Dashboard, Submit, Jobs, Reports, ReportDetail, Heatmap
│   │   ├── api.ts          # API client
│   │   ├── types.ts        # TypeScript definitions
│   │   └── index.css       # Design system & CSS tokens
│   ├── index.html
│   ├── package.json
│   └── vite.config.ts
├── docker-compose.yml
├── prd.md                  # Product Requirements Document
└── README.md
```

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
