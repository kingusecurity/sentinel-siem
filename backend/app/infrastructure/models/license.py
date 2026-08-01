"""License ORM model for Sentinel SIEM.

SQLAlchemy model for license persistence.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal

from sqlalchemy import String, Text, Integer, Numeric, DateTime, ForeignKey, Index
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.infrastructure.database.mixins import BaseModel


class LicenseModel(BaseModel):
    """License ORM model."""

    __tablename__ = "licenses"
    __table_args__ = (
        Index("ix_licenses_license_type", "license_type"),
        Index("ix_licenses_expires_at", "expires_at"),
    )

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    license_type: Mapped[str] = mapped_column(String(50), nullable=False, default="FREE")
    max_users: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    max_assets: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    current_users: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    current_assets: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    price_amount: Mapped[Decimal | None] = mapped_column(Numeric(10, 2), nullable=True)
    price_currency: Mapped[str | None] = mapped_column(String(3), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    features_json: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    metadata_json: Mapped[dict | None] = mapped_column(JSONB, nullable=True)

    # Foreign Keys
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id"),
        nullable=True,
    )

    # Relationships
    organization: Mapped["OrganizationModel | None"] = relationship(
        "OrganizationModel",
    )
