"""Report generator — assembles the canonical JSON report (§6.2)."""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from typing import Any

from sandframe.normalization.schema import NormalizedEvent
from sandframe.reporting.scorer import compute_verdict


def _derive_static_capabilities(
    static_analysis: dict[str, Any],
) -> list[dict[str, str]]:
    """Derive static capability indicators strictly from real static analysis."""
    capabilities: list[dict[str, str]] = []

    pe_meta = static_analysis.get("pe_or_elf_metadata", {})
    imports = pe_meta.get("imports", {}) if isinstance(pe_meta, dict) else {}
    all_imported_funcs = set()
    for funcs in imports.values():
        if isinstance(funcs, list):
            for f in funcs:
                all_imported_funcs.add(str(f).lower())

    extracted = static_analysis.get("extracted_strings", {})
    domains = extracted.get("domains", [])
    ips = extracted.get("ips", [])
    urls = extracted.get("urls", [])

    # Injection APIs
    if any(fn in all_imported_funcs for fn in ("virtualalloc", "virtualallocex", "writeprocessmemory", "createremotethread", "ntmapviewofsection")):
        capabilities.append({
            "name": "Process Injection / Memory Modification APIs",
            "namespace": "defense-evasion",
            "technique": "T1055",
        })

    # Network APIs or extracted IOCs
    if any(fn in all_imported_funcs for fn in ("internetopenw", "internetopena", "urldownloadtofilew", "urldownloadtofilea", "wsastartup", "socket", "connect")):
        capabilities.append({
            "name": "Network Socket & Payload Retrieval APIs",
            "namespace": "c2",
            "technique": "T1105",
        })
    elif domains or ips or urls:
        capabilities.append({
            "name": "Embedded Network Indicators / URLs",
            "namespace": "c2",
            "technique": "T1071.001",
        })

    # Anti-debugging / evasion APIs
    if any(fn in all_imported_funcs for fn in ("isdebuggerpresent", "checkremotedebuggerpresent")):
        capabilities.append({
            "name": "Anti-Debugging & VM Detection APIs",
            "namespace": "anti-analysis",
            "technique": "T1497",
        })

    # High entropy / packing
    if static_analysis.get("packed_suspected"):
        capabilities.append({
            "name": "High Entropy Obfuscation / Packed Sections",
            "namespace": "anti-analysis",
            "technique": "T1027",
        })

    # Masquerading / spoofing
    if static_analysis.get("is_spoofed"):
        capabilities.append({
            "name": "File Extension / Signature Masquerading",
            "namespace": "defense-evasion",
            "technique": "T1036",
        })

    # Archive with nested executables
    if static_analysis.get("nested_executables"):
        capabilities.append({
            "name": "Nested Executable Archive Delivery",
            "namespace": "execution",
            "technique": "T1204.002",
        })

    return capabilities


def generate_report(
    job_id: str,
    sample_meta: dict[str, Any],
    static_analysis: dict[str, Any],
    normalized_events: list[NormalizedEvent],
    attck_techniques: list[dict[str, Any]],
    network_iocs: dict[str, Any],
    suricata_alerts: list[dict[str, Any]],
    guest_os: str,
    execution_seconds: int,
    started_at: str,
    completed_at: str,
    artifact_refs: dict[str, Any] | None = None,
    analysis_mode: str = "In-Guest Orchestrated Detonation (FastAPI Daemon)",
) -> dict[str, Any]:
    """Assemble the full canonical JSON report per §6.2."""

    verdict = compute_verdict(static_analysis, attck_techniques, network_iocs, suricata_alerts)

    # Build IOC list
    dropped_hashes = []
    for evt in normalized_events:
        if evt.event_type.value in ("file_write", "file_delete"):
            path = evt.detail.get("target_path", "")
            if path:
                dropped_hashes.append(path.split("\\")[-1].split("/")[-1])

    iocs = {
        "domains": network_iocs.get("domains", []),
        "ips": network_iocs.get("ips", []),
        "dropped_file_hashes": list(set(dropped_hashes)),
        "urls": network_iocs.get("urls", []),
    }

    # Build timeline
    timeline = sorted(
        [e.to_dict() for e in normalized_events],
        key=lambda x: x.get("timestamp", ""),
    )

    static_capabilities = _derive_static_capabilities(static_analysis)

    # Build coherent analyst notes
    notes_parts = [
        f"Format detected: {sample_meta.get('file_type', 'unknown')}.",
    ]
    if static_analysis.get("is_spoofed"):
        notes_parts.append(f"CRITICAL WARNING: {static_analysis.get('spoof_detail')}.")
    if static_analysis.get("packed_suspected"):
        notes_parts.append(f"High Shannon entropy ({static_analysis.get('entropy', 0):.2f}/8.00) indicates packed or encrypted binary code.")
    if static_analysis.get("nested_executables"):
        notes_parts.append(f"Archive inspection uncovered nested executable payload(s): {', '.join(static_analysis.get('nested_executables', []))}.")
    if not normalized_events:
        notes_parts.append("Sample is non-executable static content. Dynamic VM detonation omitted.")
    else:
        notes_parts.append(f"Detonation generated {len(normalized_events)} telemetry events and mapped {len(attck_techniques)} MITRE ATT&CK technique(s).")
    notes_parts.append(f"Final Verdict: {verdict['label'].upper()} ({verdict['score']}/100).")

    analyst_notes = " ".join(notes_parts)

    report = {
        "report_id": str(uuid.uuid4()),
        "analysis_mode": analysis_mode,
        "sample": {
            "sha256": sample_meta.get("sha256", ""),
            "md5": sample_meta.get("md5", ""),
            "sha1": sample_meta.get("sha1", ""),
            "ssdeep": sample_meta.get("ssdeep", ""),
            "file_type": sample_meta.get("file_type", "unknown"),
            "size_bytes": sample_meta.get("size_bytes", 0),
            "original_filename": sample_meta.get("original_filename", ""),
            "submitted_at": sample_meta.get("first_seen", datetime.utcnow().isoformat()),
        },
        "job": {
            "job_id": job_id,
            "guest_os": guest_os,
            "execution_seconds": execution_seconds,
            "status": "complete",
            "started_at": started_at,
            "completed_at": completed_at,
        },
        "static_analysis": {
            "entropy": static_analysis.get("entropy", 0),
            "packed_suspected": static_analysis.get("packed_suspected", False),
            "is_spoofed": static_analysis.get("is_spoofed", False),
            "spoof_detail": static_analysis.get("spoof_detail", ""),
            "archive_contents": static_analysis.get("archive_contents", []),
            "nested_executables": static_analysis.get("nested_executables", []),
            "yara_matches": [
                m.get("rule", str(m)) if isinstance(m, dict) else str(m)
                for m in static_analysis.get("yara_matches", [])
            ],
            "pe_or_elf_metadata": static_analysis.get("pe_or_elf_metadata", {}),
            "extracted_strings": static_analysis.get("extracted_strings", {}),
        },
        "static_capabilities": static_capabilities,
        "analyst_notes": analyst_notes,
        "verdict": verdict,
        "attck_techniques": attck_techniques,
        "iocs": iocs,
        "network": {
            "pcap_artifact_ref": (artifact_refs or {}).get("pcap", ""),
            "suricata_alerts": suricata_alerts,
        },
        "timeline": timeline,
        "artifacts": artifact_refs or {},
    }

    return report
