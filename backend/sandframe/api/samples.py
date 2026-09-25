"""Sample intake API routes — upload, URL submission, metadata retrieval."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sandframe.analysis.static_analyzer import compute_hashes, run_static_analysis
from sandframe.auth import get_current_user
from sandframe.config import MAX_UPLOAD_SIZE_MB, SAMPLE_STORE
from sandframe.models import Sample, get_db

router = APIRouter(prefix="/api/v1/samples", tags=["samples"])


class UrlSubmission(BaseModel):
    url: str
    force_reanalysis: bool = False


@router.post("", status_code=status.HTTP_201_CREATED)
async def upload_sample(
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    user: str = Depends(get_current_user),
):
    """Upload a file for analysis (FR-1.1)."""
    # Read file contents
    contents = await file.read()
    if len(contents) > MAX_UPLOAD_SIZE_MB * 1024 * 1024:
        raise HTTPException(status_code=413, detail=f"File exceeds {MAX_UPLOAD_SIZE_MB}MB limit")

    # Write to temp, compute hashes, rename to SHA256 (FR-1.5)
    import hashlib
    sha256 = hashlib.sha256(contents).hexdigest()
    sample_path = SAMPLE_STORE / sha256

    # Check existing (FR-1.3)
    existing = await db.get(Sample, sha256)
    if existing:
        if file.filename and file.filename != existing.original_filename:
            existing.original_filename = file.filename
            static_result = run_static_analysis(sample_path, original_filename=file.filename)
            existing.static_analysis_json = json.dumps(static_result)
            await db.commit()
            return {
                "sha256": sha256,
                "status": "updated",
                "message": f"Sample filename updated to {file.filename}",
                "static_analysis": static_result,
            }
        return {
            "sha256": sha256,
            "status": "exists",
            "message": "Sample already exists. Use force_reanalysis to re-analyze.",
            "static_analysis": json.loads(existing.static_analysis_json) if existing.static_analysis_json else None,
        }

    # Save file
    sample_path.write_bytes(contents)

    # Run static analysis (FR-2.1–2.5)
    static_result = run_static_analysis(sample_path, original_filename=file.filename)

    # Store in DB
    sample = Sample(
        sha256=sha256,
        md5=static_result["hashes"]["md5"],
        sha1=static_result["hashes"]["sha1"],
        ssdeep=static_result["hashes"].get("ssdeep"),
        original_filename=file.filename or "unknown",
        file_type=static_result["file_type"],
        size_bytes=len(contents),
        static_analysis_json=json.dumps(static_result),
    )
    db.add(sample)
    await db.commit()

    return {
        "sha256": sha256,
        "status": "uploaded",
        "file_type": static_result["file_type"],
        "suggested_os": static_result["suggested_os"],
        "static_analysis": static_result,
    }


@router.post("/url", status_code=status.HTTP_201_CREATED)
async def submit_url(
    req: UrlSubmission,
    db: AsyncSession = Depends(get_db),
    user: str = Depends(get_current_user),
):
    """Submit a URL for analysis (FR-1.2) — stores URL metadata for in-guest fetch."""
    import hashlib
    url_hash = hashlib.sha256(req.url.encode()).hexdigest()

    existing = await db.get(Sample, url_hash)
    if existing and not req.force_reanalysis:
        return {"sha256": url_hash, "status": "exists"}

    # Create a small marker file containing the URL
    sample_path = SAMPLE_STORE / url_hash
    sample_path.write_text(req.url, encoding="utf-8")

    sample = Sample(
        sha256=url_hash,
        md5=hashlib.md5(req.url.encode()).hexdigest(),
        sha1=hashlib.sha1(req.url.encode()).hexdigest(),
        original_filename=req.url,
        file_type="url",
        size_bytes=len(req.url),
        static_analysis_json=json.dumps({"url": req.url, "hashes": {"sha256": url_hash}}),
    )
    db.add(sample)
    await db.commit()

    return {"sha256": url_hash, "status": "submitted", "url": req.url}


@router.get("/{sha256}")
async def get_sample(
    sha256: str,
    db: AsyncSession = Depends(get_db),
    user: str = Depends(get_current_user),
):
    """Get sample metadata + static analysis (FR-1.3)."""
    sample = await db.get(Sample, sha256)
    if not sample:
        raise HTTPException(status_code=404, detail="Sample not found")

    return {
        "sha256": sample.sha256,
        "md5": sample.md5,
        "sha1": sample.sha1,
        "original_filename": sample.original_filename,
        "file_type": sample.file_type,
        "size_bytes": sample.size_bytes,
        "first_seen": sample.first_seen.isoformat() if sample.first_seen else None,
        "static_analysis": json.loads(sample.static_analysis_json) if sample.static_analysis_json else None,
    }
