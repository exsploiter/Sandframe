"""Sample ORM model — stores metadata for every uploaded file."""

import datetime as dt
import uuid

from sqlalchemy import Column, DateTime, Integer, String, Text
from sqlalchemy.orm import relationship

from sandframe.models.database import Base


class Sample(Base):
    __tablename__ = "samples"

    sha256 = Column(String(64), primary_key=True)
    md5 = Column(String(32), nullable=False, index=True)
    sha1 = Column(String(40), nullable=False)
    ssdeep = Column(String(128), nullable=True)
    original_filename = Column(String(512), nullable=True)
    file_type = Column(String(64), nullable=False, default="unknown")
    size_bytes = Column(Integer, nullable=False)
    first_seen = Column(DateTime, default=dt.datetime.utcnow, nullable=False)
    static_analysis_json = Column(Text, nullable=True)  # JSONB in Postgres

    # relationships
    jobs = relationship("Job", back_populates="sample", cascade="all, delete-orphan")
