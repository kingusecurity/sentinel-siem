"""Finding ORM model for Sentinel SIEM.

SQLAlchemy model for finding persistence.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import String, Text, Integer, Float, ForeignKey, Index
from sqlalchemy.dialects.postgresql import UUID, JSONB, ARRAY
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.infrastructure.database.mixins import BaseModel


class FindingModel(BaseModel):
    """Finding ORM model."""

    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_severity", "severity"),
        Index("ix_findings_status", "status"),
        Index("ix_findings_risk_score", "risk_score"),
        Index("ix_findings_assessment_id", "assessment_id"),
        Index("ix_findings_asset_id", "asset_id"),
    )

    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    status: Mapped[str] = mapped_column(String(50), nullable=False, default="OPEN")
    recommendation: Mapped[str | None] = mapped_column(Text, nullable=True)
    references_json: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    discovered_at: Mapped[datetime | None] = mapped_column(nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(nullable=True)

    # Foreign Keys
    assessment_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("assessments.id"),
        nullable=True,
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("assets.id"),
        nullable=True,
    )

    # Relationships
    assessment: Mapped["AssessmentModel | None"] = relationship(
        "AssessmentModel",
        back_populates="findings",
    )
    asset: Mapped["AssetModel | None"] = relationship(
        "AssetModel",
        back_populates="findings",
    )
