"""Report ORM model for Sentinel SIEM.

SQLAlchemy model for report persistence.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import String, Text, Boolean, ForeignKey, Index
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.infrastructure.database.mixins import BaseModel


class ReportModel(BaseModel):
    """Report ORM model."""

    __tablename__ = "reports"
    __table_args__ = (
        Index("ix_reports_report_type", "report_type"),
        Index("ix_reports_status", "status"),
        Index("ix_reports_assessment_id", "assessment_id"),
    )

    title: Mapped[str] = mapped_column(String(255), nullable=False)
    report_type: Mapped[str] = mapped_column(String(50), nullable=False, default="summary")
    status: Mapped[str] = mapped_column(String(50), nullable=False, default="DRAFT")
    is_approved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    content_json: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    generated_at: Mapped[datetime | None] = mapped_column(nullable=True)
    distributed_at: Mapped[datetime | None] = mapped_column(nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(nullable=True)

    # Foreign Keys
    assessment_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("assessments.id"),
        nullable=True,
    )
    approved_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id"),
        nullable=True,
    )

    # Relationships
    assessment: Mapped["AssessmentModel | None"] = relationship(
        "AssessmentModel",
        back_populates="reports",
    )
    approved_by: Mapped["UserModel | None"] = relationship(
        "UserModel",
    )
