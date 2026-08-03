"""Report ORM model — stores full JSON report + verdict score."""

import datetime as dt
import uuid

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from sandframe.models.database import Base


class Report(Base):
    __tablename__ = "reports"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    job_id = Column(String(36), ForeignKey("jobs.id"), nullable=False, unique=True)
    report_json = Column(Text, nullable=False)  # Full canonical report
    verdict_score = Column(Integer, nullable=False, default=0)
    verdict_label = Column(String(16), nullable=False, default="benign")
    created_at = Column(DateTime, default=dt.datetime.utcnow, nullable=False)

    # relationships
    job = relationship("Job", back_populates="report")
    techniques = relationship("TechniqueIndex", back_populates="report", cascade="all, delete-orphan")
