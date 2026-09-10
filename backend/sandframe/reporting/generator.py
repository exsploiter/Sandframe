"""Report generator — assembles the canonical JSON report (§6.2)."""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from typing import Any

from sandframe.normalization.schema import NormalizedEvent
from sandframe.reporting.scorer import compute_verdict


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
            "yara_matches": [
                m.get("rule", str(m)) if isinstance(m, dict) else str(m)
                for m in static_analysis.get("yara_matches", [])
            ],
            "pe_or_elf_metadata": static_analysis.get("pe_or_elf_metadata", {}),
        },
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
