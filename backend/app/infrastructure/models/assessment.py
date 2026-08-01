"""Assessment ORM model for Sentinel SIEM.

SQLAlchemy model for assessment persistence.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import String, Text, ForeignKey, Index
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.infrastructure.database.mixins import BaseModel


class AssessmentModel(BaseModel):
    """Assessment ORM model."""

    __tablename__ = "assessments"
    __table_args__ = (
        Index("ix_assessments_status", "status"),
        Index("ix_assessments_created_at", "created_at"),
    )

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(50), nullable=False, default="DRAFT")
    started_at: Mapped[datetime | None] = mapped_column(nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(nullable=True)

    # Relationships
    findings: Mapped[list["FindingModel"]] = relationship(
        "FindingModel",
        back_populates="assessment",
        lazy="selectin",
    )
    assets: Mapped[list["AssetModel"]] = relationship(
        "AssetModel",
        secondary="assessment_assets",
        back_populates="assessments",
        lazy="selectin",
    )
    reports: Mapped[list["ReportModel"]] = relationship(
        "ReportModel",
        back_populates="assessment",
        lazy="selectin",
    )


class AssessmentAssetModel(BaseModel):
    """Assessment-Asset association table."""

    __tablename__ = "assessment_assets"

    assessment_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("assessments.id"),
        primary_key=True,
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("assets.id"),
        primary_key=True,
    )
