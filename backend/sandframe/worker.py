"""Job worker — full analysis pipeline from queue to report."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

from sandframe.analysis.file_type import is_detonatable
from sandframe.analysis.static_analyzer import run_static_analysis
from sandframe.attck.engine import AttckEngine
from sandframe.config import ORCHESTRATOR_MODE, SAMPLE_STORE
from sandframe.normalization.schema import NormalizedEvent
from sandframe.normalization.windows_parser import parse_sysmon_json
from sandframe.normalization.linux_parser import parse_ebpf_json
from sandframe.orchestrator.base import BaseOrchestrator, DetonationResult
from sandframe.reporting.generator import generate_report

logger = logging.getLogger(__name__)

# Singleton engine (hot-reloadable)
_attck_engine: AttckEngine | None = None


def _get_attck_engine() -> AttckEngine:
    global _attck_engine
    if _attck_engine is None:
        _attck_engine = AttckEngine()
    return _attck_engine


def _get_orchestrator() -> BaseOrchestrator:
    """Get the configured orchestrator implementation."""
    if ORCHESTRATOR_MODE == "libvirt":
        from sandframe.orchestrator.libvirt_orchestrator import LibvirtOrchestrator
        return LibvirtOrchestrator()
    else:
        from sandframe.orchestrator.mock_orchestrator import MockOrchestrator
        return MockOrchestrator()


async def run_analysis_pipeline(
    job_id: str,
    sample_sha256: str,
    guest_os: str,
    execution_seconds: int,
    original_filename: str = "",
) -> dict[str, Any]:
    """
    Full analysis pipeline:
    1. Static analysis
    2. Detonation (via orchestrator)
    3. Normalization
    4. ATT&CK mapping
    5. Report generation
    """
    sample_path = SAMPLE_STORE / sample_sha256
    started_at = datetime.utcnow().isoformat()

    # ── 1. Static Analysis ─────────────────────────────────────────────
    logger.info("[%s] Running static analysis on %s", job_id, sample_sha256[:16])
    static_result = run_static_analysis(sample_path)

    # ── 2. Gated Detonation (PRD v1.1 / VR-10 / Executability Gate) ──────
    detonatable = is_detonatable(static_result.get("file_type", "unknown"), sample_path, static_result)

    if detonatable:
        logger.info("[%s] Starting detonation (os=%s, %ds)", job_id, guest_os, execution_seconds)
        orchestrator = _get_orchestrator()

        guest = await orchestrator.acquire_guest(guest_os)
        if guest is None:
            raise RuntimeError(f"No available {guest_os} guest VM")

        try:
            await orchestrator.revert_snapshot(guest)
            await orchestrator.boot_guest(guest)
            await orchestrator.inject_sample(guest, sample_path)
            det_result = await orchestrator.execute_sample(guest, execution_seconds)
        finally:
            await orchestrator.release_guest(guest)

        if not det_result.success:
            raise RuntimeError(f"Detonation failed: {det_result.error}")

        # ── 3. Normalization ───────────────────────────────────────────────
        logger.info("[%s] Normalizing %d telemetry events", job_id, len(det_result.telemetry_events))
        if guest_os == "windows":
            normalized_events = parse_sysmon_json(det_result.telemetry_events, job_id)
        else:
            normalized_events = parse_ebpf_json(det_result.telemetry_events, job_id)

        # ── 4. ATT&CK Mapping ─────────────────────────────────────────────
        engine = _get_attck_engine()
        attck_techniques = engine.evaluate(normalized_events)
        analysis_mode = "In-Guest Orchestrated Detonation (FastAPI Daemon)"
        logger.info("[%s] Detected %d ATT&CK techniques", job_id, len(attck_techniques))
    else:
        logger.info("[%s] Gated: Skipping in-guest detonation for non-executable file (%s)", job_id, static_result.get("file_type"))
        det_result = DetonationResult(
            success=True,
            telemetry_events=[],
            network_iocs={"domains": [], "ips": [], "urls": []},
            suricata_alerts=[],
        )
        normalized_events = []
        attck_techniques = []
        analysis_mode = "Static Analysis Only (Non-Executable File)"

    # ── 5. Report Generation ───────────────────────────────────────────
    completed_at = datetime.utcnow().isoformat()

    sample_meta = {
        "sha256": sample_sha256,
        "md5": static_result["hashes"]["md5"],
        "sha1": static_result["hashes"]["sha1"],
        "ssdeep": static_result["hashes"].get("ssdeep", ""),
        "file_type": static_result["file_type"],
        "size_bytes": static_result["size_bytes"],
        "original_filename": original_filename,
        "first_seen": started_at,
    }

    report = generate_report(
        job_id=job_id,
        sample_meta=sample_meta,
        static_analysis=static_result,
        normalized_events=normalized_events,
        attck_techniques=attck_techniques,
        network_iocs=det_result.network_iocs,
        suricata_alerts=det_result.suricata_alerts,
        guest_os=guest_os if detonatable else "none",
        execution_seconds=execution_seconds if detonatable else 0,
        started_at=started_at,
        completed_at=completed_at,
        analysis_mode=analysis_mode,
    )

    logger.info("[%s] Report generated — verdict: %s (%d/100) mode: %s",
                job_id, report["verdict"]["label"], report["verdict"]["score"], analysis_mode)

    return report
