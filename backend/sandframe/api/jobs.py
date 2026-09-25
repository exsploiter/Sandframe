"""Job API routes — create detonation jobs and poll status."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from sandframe.auth import get_current_user
from sandframe.config import DEFAULT_EXECUTION_SECONDS
from sandframe.models import AuditLog, Job, Report, Sample, TechniqueIndex, get_db
from sandframe.worker import run_analysis_pipeline

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/jobs", tags=["jobs"])


class JobCreate(BaseModel):
    sample_sha256: str
    original_filename: str | None = None
    guest_os: str | None = None  # Auto-detect if None
    execution_seconds: int = DEFAULT_EXECUTION_SECONDS


async def _run_job(job_id: str, sample_sha256: str, guest_os: str, execution_seconds: int, original_filename: str):
    """Background task that runs the full analysis pipeline."""
    from sandframe.models.database import async_session

    async with async_session() as db:
        # Update status → detonating
        job = await db.get(Job, job_id)
        if not job:
            return
        job.status = "detonating"
        job.started_at = datetime.utcnow()
        db.add(AuditLog(job_id=job_id, action="detonation_started", detail=f"os={guest_os}"))
        await db.commit()

        try:
            report_data = await run_analysis_pipeline(
                job_id=job_id,
                sample_sha256=sample_sha256,
                guest_os=guest_os,
                execution_seconds=execution_seconds,
                original_filename=original_filename,
            )

            # Update status → analyzing
            job.status = "analyzing"
            await db.commit()

            # Store report
            report = Report(
                id=report_data["report_id"],
                job_id=job_id,
                report_json=json.dumps(report_data),
                verdict_score=report_data["verdict"]["score"],
                verdict_label=report_data["verdict"]["label"],
            )
            db.add(report)

            # Index techniques for heatmap queries
            for tech in report_data.get("attck_techniques", []):
                db.add(TechniqueIndex(
                    report_id=report.id,
                    technique_id=tech["technique_id"],
                    technique_name=tech["name"],
                    confidence=tech["confidence"],
                ))

            # Mark complete
            job.status = "complete"
            job.completed_at = datetime.utcnow()
            db.add(AuditLog(job_id=job_id, action="job_completed",
                            detail=f"verdict={report_data['verdict']['label']} score={report_data['verdict']['score']}"))
            await db.commit()

        except Exception as e:
            logger.exception("[%s] Job failed", job_id)
            job.status = "failed"
            job.failure_reason = str(e)
            job.completed_at = datetime.utcnow()
            db.add(AuditLog(job_id=job_id, action="job_failed", detail=str(e)))
            await db.commit()


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_job(
    req: JobCreate,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    user: str = Depends(get_current_user),
):
    """Create a detonation job for an existing sample."""
    sample = await db.get(Sample, req.sample_sha256)
    if not sample:
        raise HTTPException(status_code=404, detail="Sample not found. Upload it first.")

    # Auto-detect OS from static analysis
    guest_os = req.guest_os
    if not guest_os:
        static = json.loads(sample.static_analysis_json) if sample.static_analysis_json else {}
        guest_os = static.get("suggested_os", "windows")

    job = Job(
        sample_sha256=req.sample_sha256,
        guest_os=guest_os,
        execution_seconds=req.execution_seconds,
    )
    db.add(job)
    db.add(AuditLog(job_id=job.id, action="job_created", detail=f"os={guest_os} exec={req.execution_seconds}s"))
    await db.commit()
    await db.refresh(job)

    # Launch background pipeline
    orig_filename = req.original_filename or sample.original_filename or ""
    background_tasks.add_task(
        _run_job, job.id, req.sample_sha256, guest_os, req.execution_seconds,
        orig_filename,
    )

    return {
        "job_id": job.id,
        "status": job.status,
        "guest_os": guest_os,
        "execution_seconds": req.execution_seconds,
    }


@router.get("/{job_id}")
async def get_job(
    job_id: str,
    db: AsyncSession = Depends(get_db),
    user: str = Depends(get_current_user),
):
    """Poll job status."""
    # Use selectinload to eagerly fetch report (avoids MissingGreenlet on lazy load)
    query = select(Job).where(Job.id == job_id).options(selectinload(Job.report))
    result_rows = await db.execute(query)
    job = result_rows.scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")

    result = {
        "job_id": job.id,
        "sample_sha256": job.sample_sha256,
        "guest_os": job.guest_os,
        "status": job.status,
        "execution_seconds": job.execution_seconds,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
        "failure_reason": job.failure_reason,
    }

    # Include report ID if complete
    if job.status == "complete" and job.report:
        result["report_id"] = job.report.id

    return result


@router.get("")
async def list_jobs(
    status_filter: str | None = None,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
    user: str = Depends(get_current_user),
):
    """List recent jobs, optionally filtered by status."""
    query = (
        select(Job)
        .options(selectinload(Job.sample), selectinload(Job.report))
        .order_by(Job.created_at.desc())
        .limit(limit)
    )
    if status_filter:
        query = query.where(Job.status == status_filter)
    result = await db.execute(query)
    jobs = result.scalars().all()

    return [
        {
            "job_id": j.id,
            "sample_sha256": j.sample_sha256,
            "original_filename": j.sample.original_filename if j.sample else None,
            "guest_os": j.guest_os,
            "status": j.status,
            "execution_seconds": j.execution_seconds,
            "failure_reason": j.failure_reason,
            "report_id": j.report.id if j.report else None,
            "created_at": j.created_at.isoformat() if j.created_at else None,
            "started_at": j.started_at.isoformat() if j.started_at else None,
            "completed_at": j.completed_at.isoformat() if j.completed_at else None,
        }
        for j in jobs
    ]
