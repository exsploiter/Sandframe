# Sandframe — Automated Malware Analysis & Detonation Sandbox

[![React](https://img.shields.io/badge/React-18-61DAFB?style=flat-square&logo=react&logoColor=black)](https://reactjs.org)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.2-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://typescriptlang.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20v14-red?style=flat-square)](https://attack.mitre.org)
[![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

**Sandframe** is an advanced, self-hosted automated malware analysis and detonation sandbox platform. Built for SOC analysts, incident response teams, and security researchers, Sandframe detonates untrusted binaries and URLs in isolated guest environments, captures deep dynamic behavioral telemetry, performs multi-engine static analysis, normalizes events across operating systems, maps adversary techniques to the **MITRE ATT&CK Matrix**, and generates scored threat intelligence reports within a state-of-the-art **Cyber-Glass Interface**.

> **Disclaimer**: Sandframe is defensive security research tooling designed to run in controlled, isolated environments. It contains zero live malware samples.

---

## 📸 Cyber-Glass UI & Design System

Sandframe features a state-of-the-art **Cyber-Glass Interface** built with modern design principles:

- **Dual-Theme Support**: Instant toggle between Dark Slate (`#111a26`) and Pastel Sky Blue (`#B4CDDD`).
- **Ultra-Translucent Glassmorphism**: Frosted glass surfaces (`backdrop-filter: blur(10px)`), glowing circuit SVG traces, interactive metric cards, and responsive sidebar navigation.
- **Interactive Telemetry Views**: Real-time detonation job tracking, MITRE ATT&CK heatmaps, risk posture gauges, and downloadable reports.

---

## 🔒 Authentication & Access Control

Access to the sandbox controller requires operator authentication:

| Credential Field | Configured Value |
| :--- | :--- |
| **Username** | `admin` |
| **Password** | `sandframe` |

Upon submitting valid credentials, the system redirects directly to the `/dashboard`.

---

## 🏗️ Technical Architecture & Backend Pipeline

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    Sandframe Cyber-Glass Frontend                           │
│             (React 18 + TypeScript + Vite + Glassmorphism CSS)              │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ REST / WebSocket
                        ┌──────────────▼──────────────┐
                        │   FastAPI API Controller    │
                        │   (Routes & Auth Middleware)│
                        └──────────────┬──────────────┘
                                       │
         ┌─────────────────────────────┼─────────────────────────────┐
         │                             │                             │
┌────────▼────────┐           ┌────────▼────────┐           ┌────────▼────────┐
│ Static Analysis │           │ Job Queue Manager│           │ Report Scorer   │
│ Engine (YARA,   │           │ (Async Redis Worker)         │ & ATT&CK Mapper │
│ PE/ELF Entropy) │           └────────┬────────┘           └────────┬────────┘
└─────────────────┘                    │                             │
                               ┌───────▼───────┐                     │
                               │ Orchestrator  │                     │
                               │ (libvirt/Mock)│                     │
                               └───────┬───────┘                     │
                                       │                             │
            ┌──────────────────────────┴──────────────────────────┐  │
            │                                                     │  │
   ┌────────▼────────┐                                   ┌────────▼──▼─────┐
   │ Windows Guest VM│                                   │ Linux Guest VM  │
   │ Sysmon + ETW    │                                   │ eBPF / auditd   │
   └────────┬────────┘                                   └────────┬────────┘
            │                                                     │
            └──────────────────────────┬──────────────────────────┘
                                       │ Raw Telemetry
                            ┌──────────▼──────────┐
                            │ Normalization Engine│
                            │ (Canonical Schema)  │
                            └─────────────────────┘
```

---

## 🔬 Core Analysis Subsystems

### 1. Static Analysis Engine
- **File Parsing**: Deep inspection of PE32/PE32+ (Windows PE) and ELF (Linux) binaries using `pefile` and `LIEF`.
- **Shannon Entropy Calculation**: Computes section-level entropy; sections with entropy **> 7.2** automatically flag packed or encrypted payloads (UPX, Themida, VMProtect).
- **YARA Rule Integration**: Multi-tier YARA scanner targeting malware families, obfuscation patterns, ransomware signatures, and web shell signatures.
- **Cryptographic Hashing**: Instant calculation of MD5, SHA-1, SHA-256, and SSDEEP fuzzy hashes.

### 2. Hypervisor & VM Lifecycle Orchestration
- **Snapshot Revert**: Reverts guest VMs to a clean, uncompromised golden snapshot via `libvirt` / KVM / QEMU before every detonation run.
- **Virtio Sample Injection**: Transfers sample payloads into guest isolation environments via virtio sockets without network exposure.
- **Execution Time-Boxing**: Executes binaries for configurable windows (default: 120 seconds) with automated process termination.
- **MockOrchestrator Support**: Built-in mock mode allowing complete UI and API development without bare-metal hypervisor dependencies.

### 3. OS-Agnostic Telemetry Normalization
Normalizes disparate telemetry sources into a unified Pydantic canonical event format:
- **Windows Input**: Windows Sysmon EVTX / Event Tracing for Windows (ETW).
- **Linux Input**: eBPF syscall tracing (`tracepoints`, `kprobes`) and `auditd` event streams.
- **Normalized Outputs**: Process creation tree, memory access/injection, registry/file system modifications, and network connections.

### 4. Rule-Based MITRE ATT&CK Classification
Evaluates normalized event logs against YAML detection signatures mapping directly to **MITRE ATT&CK v14**:
- `T1055` — Process Injection (LSASS / Remote Thread Creation)
- `T1547.001` — Registry Run Keys / Startup Folder Persistence
- `T1053.003` — Cron Job Scheduled Task Persistence
- `T1003.001` — Credential Dumping (LSASS memory access)
- `T1071` — Application Layer C2 Protocol Communication
- `T1070.004` — Transitory File Self-Deletion

### 5. Weighted Verdict Risk Scoring
Calculates a overall **Risk Index (0–100)** using a weighted mathematical model:

$$\text{Risk Score} = \min\left(100, \sum w_{\text{YARA}} \cdot N_{\text{hits}} + \sum w_{\text{ATT\&CK}} \cdot S_{\text{severity}} + w_{\text{entropy}} \cdot E_{\text{flag}} + w_{\text{IDS}} \cdot I_{\text{alerts}}\right)$$

- **`0 - 30`**: Benign
- **`31 - 70`**: Suspicious
- **`71 - 100`**: Malicious

---

## 📡 REST API Reference

The backend provides a RESTful API (FastAPI) with interactive Swagger documentation available at `/docs`:

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/v1/auth/login` | Authenticate operator credentials (`admin` / `sandframe`) |
| `POST` | `/api/v1/samples/submit` | Submit a binary file or URL for static analysis & detonation |
| `GET` | `/api/v1/jobs` | Retrieve detonation job queue status (`Running`, `Completed`, `Failed`) |
| `GET` | `/api/v1/jobs/{id}` | Fetch live progress & guest agent execution state for a specific job |
| `GET` | `/api/v1/reports` | List all historical detonation reports and risk scores |
| `GET` | `/api/v1/reports/{id}` | Retrieve full JSON report, ATT&CK mapping, and extracted IOCs |
| `GET` | `/api/v1/stats/overview` | Fetch aggregate sandbox metrics, risk distributions, and posture |

---

## 🚀 Installation & Quick Start

### Prerequisites
- **Node.js**: `v18+` & `npm`
- **Python**: `v3.11+`
- **Docker & Docker Compose** (Optional, for containerized stack)

---

### Option 1: Running Locally (Development Mode)

#### 1. Frontend Setup
```bash
cd Sandframe/malware-analysis-sandbox
npm install
npm run dev
```
Open **`http://localhost:3000`** in your browser. Log in using `admin` / `sandframe`.

#### 2. Backend API Setup (Optional)
```bash
cd Sandframe/malware-analysis-sandbox/server
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn main:app --reload --port 8000
```

---

### Option 2: Docker Compose Deployment

Spin up the full containerized stack:
```bash
docker-compose up --build
```
Access the control dashboard at `http://localhost:3000`.

---

## 📁 Repository Directory Structure

```
Sandframe/
├── malware-analysis-sandbox/         # Primary Application Workspace
│   ├── client/                       # Cyber-Glass React Frontend
│   │   ├── src/
│   │   │   ├── assets/               # Branding assets & mascot graphics
│   │   │   ├── components/           # CircuitBackground, Topbar, Sidebar, StatCards
│   │   │   ├── contexts/             # ThemeContext (Light & Dark theme manager)
│   │   │   ├── pages/                # Home (Dashboard, Submit, Jobs, Reports, Heatmap), Login
│   │   │   ├── index.css             # Glassmorphic tokens & design system
│   │   │   └── App.tsx               # Application routes & Wouter router
│   │   ├── index.html                # HTML entry & font preloads (Ranade, Space Grotesk)
│   │   └── vite.config.ts            # Vite bundler configuration
│   ├── server/                       # FastAPI Backend & Detonation Pipeline
│   │   ├── analysis/                 # PE/ELF parsers & Shannon entropy engine
│   │   ├── attck/                    # ATT&CK rule evaluator & YAML rules
│   │   ├── normalization/            # Sysmon & eBPF canonical event parsers
│   │   ├── orchestrator/             # libvirt VM manager & MockOrchestrator
│   │   ├── reporting/                # Weighted verdict scorer & PDF exporter
│   │   └── main.ts                   # Server entry point
│   └── package.json                  # Scripts & dependencies
├── docker-compose.yml                # Docker stack composition
└── README.md                         # Documentation
```

---

## 📄 License

Distributed under the **MIT License**. See [`LICENSE`](LICENSE) for details.
