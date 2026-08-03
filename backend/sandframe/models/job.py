"""Job ORM model — tracks detonation job lifecycle."""

import datetime as dt
import uuid

from sqlalchemy import Column, DateTime, Enum, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from sandframe.models.database import Base


class Job(Base):
    __tablename__ = "jobs"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    sample_sha256 = Column(String(64), ForeignKey("samples.sha256"), nullable=False, index=True)
    guest_os = Column(String(8), nullable=False, default="windows")  # "windows" | "linux"
    status = Column(
        String(24),
        nullable=False,
        default="queued",
        index=True,
    )  # queued | provisioning | detonating | analyzing | complete | failed
    execution_seconds = Column(Integer, nullable=False, default=180)
    worker_id = Column(String(64), nullable=True)
    failure_reason = Column(Text, nullable=True)
    created_at = Column(DateTime, default=dt.datetime.utcnow, nullable=False)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)

    # relationships
    sample = relationship("Sample", back_populates="jobs")
    report = relationship("Report", back_populates="job", uselist=False, cascade="all, delete-orphan")
    audit_entries = relationship("AuditLog", back_populates="job", cascade="all, delete-orphan")
