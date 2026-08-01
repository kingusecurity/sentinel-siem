"""Asset ORM model for Sentinel SIEM.

SQLAlchemy model for asset persistence.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import String, Text, Boolean, Index
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.infrastructure.database.mixins import BaseModel


class AssetModel(BaseModel):
    """Asset ORM model."""

    __tablename__ = "assets"
    __table_args__ = (
        Index("ix_assets_hostname", "hostname"),
        Index("ix_assets_ip_address", "ip_address"),
        Index("ix_assets_asset_type", "asset_type"),
        Index("ix_assets_is_critical", "is_critical"),
    )

    hostname: Mapped[str | None] = mapped_column(String(253), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    mac_address: Mapped[str | None] = mapped_column(String(17), nullable=True)
    asset_type: Mapped[str | None] = mapped_column(String(100), nullable=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_critical: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    metadata_json: Mapped[dict | None] = mapped_column(JSONB, nullable=True)

    # Relationships
    findings: Mapped[list["FindingModel"]] = relationship(
        "FindingModel",
        back_populates="asset",
        lazy="selectin",
    )
    assessments: Mapped[list["AssessmentModel"]] = relationship(
        "AssessmentModel",
        secondary="assessment_assets",
        back_populates="assets",
        lazy="selectin",
    )
