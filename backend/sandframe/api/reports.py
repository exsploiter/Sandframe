"""Report API routes — retrieval, search, PDF export."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sandframe.auth import get_current_user
from sandframe.models import Report, TechniqueIndex, get_db
from sandframe.reporting.pdf_renderer import render_html, render_pdf

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])


@router.get("/{report_id}")
async def get_report(
    report_id: str,
    db: AsyncSession = Depends(get_db),
    user: str = Depends(get_current_user),
):
    """Get full report JSON."""
    report = await db.get(Report, report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return json.loads(report.report_json)


@router.get("/{report_id}/pdf")
async def get_report_pdf(
    report_id: str,
    db: AsyncSession = Depends(get_db),
    user: str = Depends(get_current_user),
):
    """Get rendered PDF/HTML report."""
    report = await db.get(Report, report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    report_data = json.loads(report.report_json)

    # Try PDF, fallback to HTML
    try:
        from weasyprint import HTML
        tmp = Path(tempfile.mktemp(suffix=".pdf"))
        render_pdf(report_data, tmp)
        return FileResponse(str(tmp), media_type="application/pdf",
                            filename=f"sandframe_report_{report_id[:8]}.pdf")
    except ImportError:
        html = render_html(report_data)
        return HTMLResponse(content=html)


@router.get("")
async def search_reports(
    technique: str | None = Query(None, description="Filter by ATT&CK technique ID"),
    min_score: int | None = Query(None, ge=0, le=100),
    max_score: int | None = Query(None, ge=0, le=100),
    limit: int = Query(50, le=200),
    db: AsyncSession = Depends(get_db),
    user: str = Depends(get_current_user),
):
    """Search/filter reports."""
    if technique:
        # Join with technique index for technique filtering
        query = (
            select(Report)
            .join(TechniqueIndex, TechniqueIndex.report_id == Report.id)
            .where(TechniqueIndex.technique_id == technique)
            .order_by(Report.created_at.desc())
            .limit(limit)
        )
    else:
        query = select(Report).order_by(Report.created_at.desc()).limit(limit)

    if min_score is not None:
        query = query.where(Report.verdict_score >= min_score)
    if max_score is not None:
        query = query.where(Report.verdict_score <= max_score)

    result = await db.execute(query)
    reports = result.scalars().all()

    summaries = []
    for r in reports:
        data = json.loads(r.report_json)
        technique_ids = [
            t.get("technique_id") for t in data.get("attck_techniques", [])
            if t.get("technique_id")
        ]
        sample = data.get("sample", {})
        verdict_data = data.get("verdict", {})
        static = data.get("static_analysis", {})
        summaries.append({
            "report_id": r.id,
            "job_id": r.job_id,
            "sha256": sample.get("sha256", ""),
            "md5": sample.get("md5", ""),
            "sha1": sample.get("sha1", ""),
            "ssdeep": sample.get("ssdeep", ""),
            "file_type": sample.get("file_type", ""),
            "original_filename": sample.get("original_filename", ""),
            "size_bytes": sample.get("size_bytes", 0),
            "verdict_score": r.verdict_score,
            "verdict_label": r.verdict_label,
            "analysis_mode": data.get("analysis_mode", ""),
            "flag_reason": verdict_data.get("flag_reason", ""),
            "score_factors": verdict_data.get("score_factors", []),
            "passed_test_cases": verdict_data.get("passed_test_cases", []),
            "is_spoofed": static.get("is_spoofed", False) if isinstance(static, dict) else False,
            "spoof_detail": static.get("spoof_detail", "") if isinstance(static, dict) else "",
            "entropy": static.get("entropy", 0) if isinstance(static, dict) else 0,
            "packed": static.get("packed_suspected", False) if isinstance(static, dict) else False,
            "technique_count": len(technique_ids),
            "technique_ids": technique_ids,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        })

    return summaries


@router.post("/compare")
async def compare_reports(
    report_a_id: str = Query(..., description="First report ID"),
    report_b_id: str = Query(..., description="Second report ID"),
    db: AsyncSession = Depends(get_db),
    user: str = Depends(get_current_user),
):
    """Compare two reports, including SSDEEP similarity."""
    report_a = await db.get(Report, report_a_id)
    report_b = await db.get(Report, report_b_id)
    if not report_a or not report_b:
        raise HTTPException(status_code=404, detail="One or both reports not found")

    data_a = json.loads(report_a.report_json)
    data_b = json.loads(report_b.report_json)

    ssdeep_a = data_a.get("sample", {}).get("ssdeep", "")
    ssdeep_b = data_b.get("sample", {}).get("ssdeep", "")

    similarity = 0
    if ssdeep_a and ssdeep_b:
        try:
            import ppdeep
            similarity = ppdeep.compare(ssdeep_a, ssdeep_b)
        except Exception:
            pass
        if similarity == 0:
            # Fallback: identical hashes = 100
            sha_a = data_a.get("sample", {}).get("sha256", "")
            sha_b = data_b.get("sample", {}).get("sha256", "")
            if sha_a and sha_a == sha_b:
                similarity = 100

    return {
        "report_a": {
            "report_id": report_a_id,
            "sha256": data_a.get("sample", {}).get("sha256", ""),
            "ssdeep": ssdeep_a,
            "score": report_a.verdict_score,
            "verdict": report_a.verdict_label,
        },
        "report_b": {
            "report_id": report_b_id,
            "sha256": data_b.get("sample", {}).get("sha256", ""),
            "ssdeep": ssdeep_b,
            "score": report_b.verdict_score,
            "verdict": report_b.verdict_label,
        },
        "ssdeep_similarity": similarity,
        "score_delta": abs(report_a.verdict_score - report_b.verdict_score),
    }
