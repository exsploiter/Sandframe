# Sandframe v2 — Roadmap

Branch: `upgrade/v2` (production deploys from this branch; `main` keeps v1).

## Principles

- **Never fabricate.** Every event, verdict and technique in a report must trace back to a real
  observation: bytes in the file, an emulator trace, a rule match, or a named intel source.
  If something was not run or not available, the report says so.
- **Samples are not kept.** Files go browser → private storage → analysis → deleted. Only hashes,
  derived features and the report are stored.
- **Explainable verdicts.** Each point of the score comes from a listed factor with its evidence.

## Architecture

```
Browser (React SPA, Vite)
  ├─ Supabase Auth (anonymous guests + email)
  ├─ Supabase Storage  ── direct upload of the sample (bypasses the 4.5 MB function limit)
  └─ /api/*  ──► FastAPI on Vercel Python Functions (Fluid, 300 s)
                   ├─ engine/  pure analysis pipeline: bytes → report
                   ├─ intel/   hash / IOC reputation sources
                   └─ Supabase Postgres (psycopg via pooler)
```

## Phases

| # | Phase | Contents |
|---|-------|----------|
| 0 | Foundation | Repo restructure, engine skeleton, report schema v2, Supabase schema + RLS, auth, uploads, rate limits, Vercel config |
| 1 | Static engine | Identification (40+ formats), hashes (md5/sha1/sha256/sha512/ssdeep/imphash/rich hash), PE deep dive (imports by capability, TLS, resources, overlay, anomalies, packers, .NET, version info, PDB, Authenticode via signify), ELF, Mach-O, Office/OLE macros (oletools), PDF, scripts (deobfuscation), LNK, archives (zip/7z/gz/tar, password "infected", recursive), strings + IOC extraction |
| 2 | Rules | YARA-Forge community ruleset + Sandframe rules, capa capability detection (ATT&CK + MBC) |
| 3 | Emulation | Mandiant speakeasy emulation of PE/shellcode → real API trace, network/file/registry/process activity, behaviors → ATT&CK |
| 4 | Intel | MalwareBazaar, VirusTotal, Hybrid Analysis, Triage, ThreatFox, URLhaus, OTX, CIRCL hashlookup (known-good); IOC enrichment; caching |
| 5 | Verdict | Evidence-weighted scoring (saturating, order-independent), confidence, family attribution, ATT&CK mapping with evidence, similarity search |
| 6 | AI analyst | Groq-grounded summary, technical narrative, response actions, detection ideas |
| 7 | URL analysis | SSRF-safe fetch, redirect chain, TLS, phishing heuristics, downloaded payload → file pipeline |
| 8 | Outputs | JSON, STIX 2.1, MISP, IOC CSV, generated YARA rule, printable PDF report, public share links, public API + tokens |
| 9 | Frontend | Full rebuild: live pipeline view, tabbed report, ATT&CK matrix, history/search, compare, heatmap, settings |
| 10 | Ship | Tests, CI, Vercel + Supabase deploy, docs |
