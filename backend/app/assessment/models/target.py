"""Target Model for Sentinel SIEM.

Assessment target entities.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from sqlalchemy import (
    Column,
    String,
    Boolean,
    DateTime,
    ForeignKey,
    Text,
    Integer,
    Index,
    JSON,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from app.infrastructure.database.base import Base, TimestampMixin


class TargetType(str, Enum):
    """Target types."""

    SINGLE_HOST = "single_host"
    MULTIPLE_HOSTS = "multiple_hosts"
    CIDR = "cidr"
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    URL = "url"
    CLOUD_ACCOUNT = "cloud_account"
    KUBERNETES = "kubernetes"
    CONTAINER = "container"


class TargetStatus(str, Enum):
    """Target status."""

    PENDING = "pending"
    VALIDATING = "validating"
    VALID = "valid"
    INVALID = "invalid"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


class AssessmentTarget(Base, TimestampMixin):
    """Assessment target domain model.

    Represents a target to be assessed.

    Attributes:
        id: Unique target identifier.
        assessment_id: Parent assessment.
        name: Target name/label.
        target_type: Type of target.
        address: Target address (IP, hostname, URL, etc.).
        port_range: Port range to scan.
        status: Current target status.
        metadata: Additional target metadata.
        config: Target-specific configuration.
        validation_result: Validation result details.
        error_message: Error message if failed.
        priority: Target priority for execution ordering.
        group: Target group for parallel execution.
        created_at: Creation timestamp.
        updated_at: Last update timestamp.
    """

    __tablename__ = "assessment_targets"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    assessment_id = Column(UUID(as_uuid=True), ForeignKey("assessments.id"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    target_type = Column(String(50), nullable=False, index=True)
    address = Column(String(500), nullable=False)
    port_range = Column(String(100), nullable=True)
    status = Column(String(20), nullable=False, default=TargetStatus.PENDING, index=True)
    metadata = Column(JSON, nullable=True)
    config = Column(JSON, nullable=True)
    validation_result = Column(JSON, nullable=True)
    error_message = Column(Text, nullable=True)
    priority = Column(Integer, default=0, nullable=False)
    group = Column(String(100), nullable=True, index=True)

    # Relationships
    assessment = relationship("Assessment", back_populates="targets")

    __table_args__ = (
        Index("ix_targets_assessment_status", "assessment_id", "status"),
        Index("ix_targets_assessment_group", "assessment_id", "group"),
        Index("ix_targets_type_status", "target_type", "status"),
    )

    @property
    def is_resolvable(self) -> bool:
        """Check if target type requires resolution."""
        return self.target_type in {
            TargetType.DOMAIN,
            TargetType.SUBDOMAIN,
            TargetType.CIDR,
            TargetType.CLOUD_ACCOUNT,
            TargetType.KUBERNETES,
        }

    @property
    def is_url_based(self) -> bool:
        """Check if target is URL-based."""
        return self.target_type == TargetType.URL

    @property
    def host_count(self) -> int:
        """Estimate number of hosts from target."""
        if self.target_type == TargetType.SINGLE_HOST:
            return 1
        elif self.target_type == TargetType.MULTIPLE_HOSTS:
            if self.address:
                return len(self.address.split(","))
            return 0
        elif self.target_type == TargetType.CIDR:
            # Simple CIDR estimation
            if "/" in self.address:
                try:
                    prefix = int(self.address.split("/")[1])
                    return max(1, 2 ** (32 - prefix) - 2)
                except (ValueError, IndexError):
                    pass
            return 1
        return 1

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "id": str(self.id),
            "assessment_id": str(self.assessment_id),
            "name": self.name,
            "target_type": self.target_type,
            "address": self.address,
            "port_range": self.port_range,
            "status": self.status,
            "metadata": self.metadata,
            "config": self.config,
            "validation_result": self.validation_result,
            "error_message": self.error_message,
            "priority": self.priority,
            "group": self.group,
            "is_resolvable": self.is_resolvable,
            "is_url_based": self.is_url_based,
            "host_count": self.host_count,
        }
