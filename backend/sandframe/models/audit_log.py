"""Audit log — append-only record of orchestrator actions."""

import datetime as dt

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from sandframe.models.database import Base


class AuditLog(Base):
    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True, autoincrement=True)
    job_id = Column(String(36), ForeignKey("jobs.id"), nullable=True, index=True)
    action = Column(String(64), nullable=False)
    timestamp = Column(DateTime, default=dt.datetime.utcnow, nullable=False)
    detail = Column(Text, nullable=True)

    job = relationship("Job", back_populates="audit_entries")
