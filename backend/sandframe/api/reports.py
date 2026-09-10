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
        summaries.append({
            "report_id": r.id,
            "job_id": r.job_id,
            "sha256": data.get("sample", {}).get("sha256", ""),
            "file_type": data.get("sample", {}).get("file_type", ""),
            "original_filename": data.get("sample", {}).get("original_filename", ""),
            "verdict_score": r.verdict_score,
            "verdict_label": r.verdict_label,
            "analysis_mode": data.get("analysis_mode", ""),
            "technique_count": len(technique_ids),
            "technique_ids": technique_ids[:5],  # Capped for list view
            "created_at": r.created_at.isoformat() if r.created_at else None,
        })

    return summaries
