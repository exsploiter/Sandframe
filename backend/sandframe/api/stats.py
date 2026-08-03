"""Stats API routes — aggregate ATT&CK heatmap."""

from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sandframe.auth import get_current_user
from sandframe.models import Report, TechniqueIndex, get_db

router = APIRouter(prefix="/api/v1/stats", tags=["stats"])


@router.get("/heatmap")
async def get_heatmap(
    db: AsyncSession = Depends(get_db),
    user: str = Depends(get_current_user),
):
    """Aggregate ATT&CK technique heatmap across all reports."""
    query = (
        select(
            TechniqueIndex.technique_id,
            TechniqueIndex.technique_name,
            TechniqueIndex.confidence,
            func.count(TechniqueIndex.id).label("count"),
        )
        .group_by(TechniqueIndex.technique_id, TechniqueIndex.technique_name, TechniqueIndex.confidence)
        .order_by(func.count(TechniqueIndex.id).desc())
    )
    result = await db.execute(query)
    rows = result.all()

    # Group by technique
    techniques: dict[str, dict] = {}
    for row in rows:
        tid = row.technique_id
        if tid not in techniques:
            techniques[tid] = {
                "technique_id": tid,
                "technique_name": row.technique_name,
                "total_count": 0,
                "by_confidence": {"high": 0, "medium": 0, "low": 0},
            }
        techniques[tid]["total_count"] += row.count
        techniques[tid]["by_confidence"][row.confidence] += row.count

    # Total reports for percentage
    total_query = select(func.count(Report.id))
    total_result = await db.execute(total_query)
    total_reports = total_result.scalar() or 1

    return {
        "total_reports": total_reports,
        "techniques": sorted(techniques.values(), key=lambda t: t["total_count"], reverse=True),
    }


@router.get("/overview")
async def get_overview(
    db: AsyncSession = Depends(get_db),
    user: str = Depends(get_current_user),
):
    """Dashboard overview stats."""
    from sandframe.models import Job, Sample

    total_samples = (await db.execute(select(func.count(Sample.sha256)))).scalar() or 0
    total_jobs = (await db.execute(select(func.count(Job.id)))).scalar() or 0
    total_reports = (await db.execute(select(func.count(Report.id)))).scalar() or 0
    active_jobs = (await db.execute(
        select(func.count(Job.id)).where(Job.status.in_(["queued", "provisioning", "detonating", "analyzing"]))
    )).scalar() or 0

    # Verdict distribution
    malicious = (await db.execute(
        select(func.count(Report.id)).where(Report.verdict_label == "malicious")
    )).scalar() or 0
    suspicious = (await db.execute(
        select(func.count(Report.id)).where(Report.verdict_label == "suspicious")
    )).scalar() or 0
    benign = (await db.execute(
        select(func.count(Report.id)).where(Report.verdict_label == "benign")
    )).scalar() or 0

    # Average score
    avg_score = (await db.execute(select(func.avg(Report.verdict_score)))).scalar() or 0

    return {
        "total_samples": total_samples,
        "total_jobs": total_jobs,
        "total_reports": total_reports,
        "active_jobs": active_jobs,
        "verdict_distribution": {"malicious": malicious, "suspicious": suspicious, "benign": benign},
        "average_score": round(float(avg_score), 1),
    }
