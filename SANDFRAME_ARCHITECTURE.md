# Sandframe Technical Architecture & Visual Flowchart

This document provides a comprehensive, visual box diagram and architectural breakdown of **Sandframe**, showing the complete lifecycle of a sample: from submission, through static parsing, gated dynamic orchestration, telemetry normalization, MITRE ATT&CK mapping, and the transparent mathematical verdict scoring engine.

---

## 1. End-to-End Visual Flowchart

```
┌─────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                       STAGE 1: INGESTION & SUBMISSION                                       │
│                                                                                                             │
│   [ User Submits File / Payload ]  ───►  [ Web Dashboard / REST API ]                                       │
│                                                   │                                                         │
│                                                   ▼                                                         │
│                                    ┌─────────────────────────────┐                                          │
│                                    │   POST /api/v1/samples      │                                          │
│                                    │  (Save to /data/samples/)   │                                          │
│                                    └──────────────┬──────────────┘                                          │
│                                                   │                                                         │
│                                                   ▼                                                         │
│                                    ┌─────────────────────────────┐                                          │
│                                    │ Compute Cryptographic Hashes│                                          │
│                                    │ • SHA-256 (Primary Key ID)  │                                          │
│                                    │ • MD5 & SHA-1               │                                          │
│                                    │ • SSDEEP (Fuzzy Hash)       │                                          │
│                                    │ • Preserve Original Filename│                                          │
│                                    └──────────────┬──────────────┘                                          │
│                                                   │                                                         │
│                                                   ▼                                                         │
│                                    ┌─────────────────────────────┐                                          │
│                                    │     POST /api/v1/jobs       │                                          │
│                                    │   (Spawn Background Worker) │                                          │
│                                    └──────────────┬──────────────┘                                          │
└───────────────────────────────────────────────────┼─────────────────────────────────────────────────────────┘
                                                    │
                                                    ▼
┌─────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                  STAGE 2: DEEP STATIC ANALYSIS & INSPECTION                                 │
│                                                                                                             │
│                               ┌───────────────────────────────────────┐                                     │
│                               │  Static Analyzer (run_static_analysis)│                                     │
│                               └───────────────────┬───────────────────┘                                     │
│                                                   │                                                         │
│         ┌────────────────────────┬────────────────┴────────────────┬────────────────────────┐               │
│         ▼                        ▼                                 ▼                        ▼               │
│  ┌──────────────┐       ┌──────────────────┐             ┌──────────────────┐      ┌──────────────────┐     │
│  │ Magic Bytes  │       │  Shannon Entropy │             │  PE / ELF Parser │      │ Signatures / IOCs│     │
│  │ & Spoofing   │       │  & Packing Check │             │  & Authenticode  │      │ & Threat Strings │     │
│  │──────────────│       │──────────────────│             │──────────────────│      │──────────────────│     │
│  │• Check Header│       │• Whole-file &    │             │• IAT Imports     │      │• YARA Signatures │     │
│  │  MZ / ELF /PK│       │  Section Entropy │             │  - Injection APIs│      │  threat matching │     │
│  │• Compare with│       │• Threshold >7.20 │             │  - C2 Net APIs   │      │• Regex String Ext│     │
│  │  Declared Ext│       │  flags packing   │             │  - Anti-Debug    │      │  - IPv4 / Domain │     │
│  │• Masquerading│       │• Zip compressed  │             │• Digital Certs   │      │  - URLs / C2s    │     │
│  │  Check T1036 │       │  archive bypass  │             │  (signtool check)│      │• Suspicious APIs │     │
│  └──────┬───────┘       └────────┬─────────┘             └────────┬─────────┘      └────────┬─────────┘     │
│         │                        │                                │                         │               │
│         └────────────────────────┼────────────────────────────────┴─────────────────────────┘               │
│                                  │                                                                          │
│                                  ▼                                                                          │
│                     ┌──────────────────────────┐                                                            │
│                     │  Gated Executability     │                                                            │
│                     │  (is_detonatable check)  │                                                            │
│                     └────────────┬─────────────┘                                                            │
└──────────────────────────────────┼──────────────────────────────────────────────────────────────────────────┘
                                   │
                  ┌────────────────┴────────────────┐
                  │                                 │
                  ▼ (Non-Executable)                ▼ (Executable / Script / Masqueraded)
┌───────────────────────────────────┐    ┌────────────────────────────────────────────────────────────────────┐
│      STATIC ONLY EXECUTION        │    │          STAGE 3: DYNAMIC DETONATION & ORCHESTRATION               │
│                                   │    │                                                                    │
│ • Skip sandbox VM execution       │    │ ┌────────────────────────────────────────────────────────────────┐ │
│ • Preserve authentic file state   │    │ │ Acquire Guest VM (Windows / Linux Target OS)                   │ │
│ • Zero fabricated C2/telemetry    │    │ └───────────────────────────────┬────────────────────────────────┘ │
│ • Fast report processing          │    │                                 │                                  │
│                                   │    │                                 ▼                                  │
│                                   │    │ ┌────────────────────────────────────────────────────────────────┐ │
│                                   │    │ │ Revert VM Disk to Clean Snapshot & Boot Guest                  │ │
│                                   │    │ └───────────────────────────────┬────────────────────────────────┘ │
│                                   │    │                                 │                                  │
│                                   │    │                                 ▼                                  │
│                                   │    │ ┌────────────────────────────────────────────────────────────────┐ │
│                                   │    │ │ Inject Binary via In-Guest Agent & Detonate (Execution Window) │ │
│                                   │    │ └───────────────────────────────┬────────────────────────────────┘ │
│                                   │    │                                 │                                  │
│                                   │    │        ┌────────────────────────┴────────────────────────┐         │
│                                   │    │        ▼                                                 ▼         │
│                                   │    │ ┌──────────────────────────────┐        ┌────────────────────────┐ │
│                                   │    │ │ In-Guest Telemetry Probes    │        │ Suricata Network IDS   │ │
│                                   │    │ │ • Windows: Sysmon ETW Events │        │ • Bridge packet capture│ │
│                                   │    │ │ • Linux: eBPF Kernel Probes  │        │ • Signature PCAP alert │ │
│                                   │    │ └──────────────┬───────────────┘        └────────┬───────────────┘ │
│                                   │    │                │                                 │                 │
│                                   │    │                └────────────────┬────────────────┘                 │
│                                   │    │                                 │                                  │
│                                   │    │                                 ▼                                  │
│                                   │    │ ┌────────────────────────────────────────────────────────────────┐ │
│                                   │    │ │ Retrieve Raw Telemetry JSON & Release / Teardown VM            │ │
│                                   │    │ └───────────────────────────────┬────────────────────────────────┘ │
└─────────────────┬─────────────────┘    └─────────────────────────────────┼──────────────────────────────────┘
                  │                                                        │
                  │                                                        ▼
                  │                      ┌────────────────────────────────────────────────────────────────────┐
                  │                      │          STAGE 4: NORMALIZATION & ATT&CK MAPPING                   │
                  │                      │                                                                    │
                  │                      │ ┌────────────────────────────────────────────────────────────────┐ │
                  │                      │ │ Canonical Normalizer (parse_sysmon_json / parse_ebpf_json)     │ │
                  │                      │ │ Transforms raw events into typed NormalizedEvent stream:       │ │
                  │                      │ │ ProcessEvent | FileEvent | NetworkEvent | RegistryEvent        │ │
                  │                      │ └───────────────────────────────┬────────────────────────────────┘ │
                  │                      │                                 │                                  │
                  │                      │                                 ▼                                  │
                  │                      │ ┌────────────────────────────────────────────────────────────────┐ │
                  │                      │ │ MITRE ATT&CK Matrix Engine (attck/engine.py)                   │ │
                  │                      │ │ • Evaluates behavioral patterns against 200+ techniques        │ │
                  │                      │ │ • Assigns High, Medium, or Low confidence tags                 │ │
                  │                      │ └───────────────────────────────┬────────────────────────────────┘ │
                  │                      └─────────────────────────────────┼──────────────────────────────────┘
                  │                                                        │
                  └───────────────────────────────┬────────────────────────┘
                                                  │
                                                  ▼
┌─────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                             STAGE 5: TRANSPARENT MATHEMATICAL SCORING ENGINE                                │
│                                         (sandframe/reporting/scorer.py)                                     │
│                                                                                                             │
│    PENALTY FACTORS                                                                     POINTS               │
│   ┌───────────────────────────────────────────────────────────────────────────────┬──────────────┐          │
│   │ 1. Extension Spoofing & Masquerading (MITRE T1036)                             │  +80 pts     │          │
│   ├───────────────────────────────────────────────────────────────────────────────┼──────────────┤          │
│   │ 2. Static YARA Malware Signature Match (+15 pts/hit, capped at 40)            │  +15 to +40  │          │
│   ├───────────────────────────────────────────────────────────────────────────────┼──────────────┤          │
│   │ 3. Whole-file / Section Shannon Entropy Obfuscation (> 7.20 bits/byte)        │  +10 pts     │          │
│   ├───────────────────────────────────────────────────────────────────────────────┼──────────────┤          │
│   │ 4. MITRE ATT&CK Behaviors (High Conf: +12, Med: +7, Low: +3, capped at 50)    │  +3 to +50   │          │
│   ├───────────────────────────────────────────────────────────────────────────────┼──────────────┤          │
│   │ 5. Extracted Network Indicators (Domains/IPs: +5 each, capped at 30)          │  +5 to +30   │          │
│   ├───────────────────────────────────────────────────────────────────────────────┼──────────────┤          │
│   │ 6. Suricata IDS Network Signature Alerts (High: +10, Med: +5, capped at 25)   │  +5 to +25   │          │
│   └───────────────────────────────────────────────────────────────────────────────┴──────────────┘          │
│                                                   │                                                         │
│                                                   ▼                                                         │
│                      ┌──────────────────────────────────────────────────────────┐                           │
│                      │ Raw Threat Points = min(Sum of All Positive Factors, 100)│                           │
│                      │ If Masqueraded == True ──► Raw Score = max(Raw, 80)      │                           │
│                      └────────────────────────────┬─────────────────────────────┘                           │
│                                                   │                                                         │
│                                                   ▼                                                         │
│    AUTHENTICODE TRUST SUPPRESSION CHECK                                                                     │
│   ┌───────────────────────────────────────────────────────────────────────────────┬──────────────┐          │
│   │ • Cryptographically Valid Cert + Known Root Publisher (Microsoft, Google, etc)│  -40 pts     │          │
│   │ • Cryptographically Valid Cert + Other Trusted Signer                         │  -20 pts     │          │
│   │ • Unsigned, Self-Signed, or Invalid Signature                                 │    0 pts     │          │
│   └───────────────────────────────────────────────────────────────────────────────┴──────────────┘          │
│                                                   │                                                         │
│                                                   ▼                                                         │
│                      ┌──────────────────────────────────────────────────────────┐                           │
│                      │ Final Verdict Score = max(0, Raw Threat - Suppression)   │                           │
│                      └────────────────────────────┬─────────────────────────────┘                           │
└───────────────────────────────────────────────────┼─────────────────────────────────────────────────────────┘
                                                    │
                                                    ▼
┌─────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 STAGE 6: VERDICT CLASSIFICATION & REPORTING                                 │
│                                                                                                             │
│                         ┌────────────────────────────────────────────────┐                                  │
│                         │        Verdict Threshold Classification        │                                  │
│                         └───────────────────────┬────────────────────────┘                                  │
│                                                 │                                                           │
│                  ┌──────────────────────────────┼──────────────────────────────┐                            │
│                  ▼                              ▼                              ▼                            │
│         [ 0 – 29 Points ]             [ 30 – 69 Points ]             [ 70 – 100 Points ]                    │
│      ╔══════════════════════╗       ╔══════════════════════╗       ╔══════════════════════╗                 │
│      ║    BENIGN / CLEAN    ║       ║      SUSPICIOUS      ║       ║      MALICIOUS       ║                 │
│      ║  Passed Verification ║       ║ Moderate Threat Risk ║       ║ High-Risk Confirmed  ║                 │
│      ╚══════════════════════╝       ╚══════════════════════╝       ╚══════════════════════╝                 │
│                  │                              │                              │                            │
│                  └──────────────────────────────┼──────────────────────────────┘                            │
│                                                 │                                                           │
│                                                 ▼                                                           │
│                      ┌──────────────────────────────────────────────────────────┐                           │
│                      │  Security Verification Checklist (7-Point Baseline Audit)│                           │
│                      │  1. [PASSED] Extension & Magic Byte Integrity            │                           │
│                      │  2. [PASSED] Static YARA Signature Ruleset Check         │                           │
│                      │  3. [PASSED] Binary Entropy & Packing Inspection         │                           │
│                      │  4. [PASSED] MITRE ATT&CK Behavioral Matrix              │                           │
│                      │  5. [PASSED] Network & C2 Egress Inspection              │                           │
│                      │  6. [PASSED] Process & Execution Integrity               │                           │
│                      │  7. [PASSED] Persistence & Dropped File Integrity        │                           │
│                      └──────────────────────────┬───────────────────────────────┘                           │
│                                                 │                                                           │
│                                                 ▼                                                           │
│                      ┌──────────────────────────────────────────────────────────┐                           │
│                      │            Canonical JSON Report Generator               │                           │
│                      │ • Mathematical Factor Audit List                         │                           │
│                      │ • Authenticode Subject & Issuer Details                  │                           │
│                      │ • Full Process Tree & Subprocess Arguments               │                           │
│                      │ • Network IOC & Suricata IDS Alert Logs                  │                           │
│                      └──────────────────────────┬───────────────────────────────┘                           │
│                                                 │                                                           │
│                                                 ▼                                                           │
│                      ┌──────────────────────────────────────────────────────────┐                           │
│                      │          Sandframe Cyber-Glass Web Dashboard             │                           │
│                      │ • Real-time Threat Gauge & Severity Badge                │                           │
│                      │ • Interactive Mathematical Scoring Table                 │                           │
│                      │ • Security Verification Checklist View                   │                           │
│                      │ • MITRE Matrix Heatmap & Process Timeline Graph          │                           │
│                      └──────────────────────────────────────────────────────────┘                           │
└─────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Mathematical Scoring Table Reference

| Factor | Condition / Metric | Point Value | Maximum Cap |
| :--- | :--- | :--- | :--- |
| **Masquerading (T1036)** | File extension mismatches true magic bytes | **+80 pts** (sets 80-pt floor) | 80 pts |
| **YARA Signatures** | Threat signature match | **+15 pts** per hit | 40 pts |
| **High Entropy / Packing** | Shannon entropy $> 7.20$ bits/byte on binary | **+10 pts** | 10 pts |
| **MITRE ATT&CK Behavior** | High Confidence Technique<br>Medium Confidence Technique<br>Low Confidence Technique | **+12 pts** each<br>**+7 pts** each<br>**+3 pts** each | 50 pts |
| **Network IOCs** | Extracted suspicious domain or IP | **+5 pts** each | 30 pts |
| **Suricata IDS Alerts** | High Severity ($\le 1$)<br>Medium Severity ($> 1$) | **+10 pts** each<br>**+5 pts** each | 25 pts |
| **Authenticode Suppression** | Valid signature by Known Major Publisher<br>Valid signature by Other Trusted Signer | **-40 pts**<br>**-20 pts** | Subtracted after sum |
