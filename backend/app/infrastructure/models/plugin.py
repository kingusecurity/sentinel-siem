"""Plugin ORM model for Sentinel SIEM.

SQLAlchemy model for plugin persistence.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import String, Text, Boolean, Index
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.infrastructure.database.mixins import BaseModel


class PluginModel(BaseModel):
    """Plugin ORM model."""

    __tablename__ = "plugins"
    __table_args__ = (
        Index("ix_plugins_name", "name"),
        Index("ix_plugins_state", "state"),
    )

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[str] = mapped_column(String(50), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    state: Mapped[str] = mapped_column(String(50), nullable=False, default="INACTIVE")
    config_json: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    dependencies_json: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    loaded_at: Mapped[datetime | None] = mapped_column(nullable=True)
    last_error_at: Mapped[datetime | None] = mapped_column(nullable=True)
