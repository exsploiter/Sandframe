"""TechniqueIndex — denormalized for fast heatmap queries."""

from sqlalchemy import Column, ForeignKey, Integer, String
from sandframe.models.database import Base
from sqlalchemy.orm import relationship


class TechniqueIndex(Base):
    __tablename__ = "attck_technique_index"

    id = Column(Integer, primary_key=True, autoincrement=True)
    report_id = Column(String(36), ForeignKey("reports.id"), nullable=False, index=True)
    technique_id = Column(String(16), nullable=False, index=True)  # e.g. T1055
    technique_name = Column(String(128), nullable=False)
    confidence = Column(String(8), nullable=False, default="medium")  # high | medium | low

    report = relationship("Report", back_populates="techniques")
