"""Profile Model for Sentinel SIEM.

Assessment profile entities for reusable scan configurations.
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


class ProfileType(str, Enum):
    """Profile types."""

    QUICK_SCAN = "quick_scan"
    FULL_ASSESSMENT = "full_assessment"
    EXTERNAL_ATTACK_SURFACE = "external_attack_surface"
    INTERNAL_NETWORK = "internal_network"
    WEB_APPLICATION = "web_application"
    COMPLIANCE = "compliance"
    CUSTOM = "custom"


class ScannerType(str, Enum):
    """Scanner types supported by profiles."""

    PORT_SCANNER = "port_scanner"
    VULNERABILITY_SCANNER = "vulnerability_scanner"
    WEB_SCANNER = "web_scanner"
    SSL_SCANNER = "ssl_scanner"
    DNS_SCANNER = "dns_scanner"
    CLOUD_SCANNER = "cloud_scanner"
    COMPLIANCE_SCANNER = "compliance_scanner"
    SUBDOMAIN_ENUMERATOR = "subdomain_enumerator"


class AssessmentProfile(Base, TimestampMixin):
    """Assessment profile domain model.

    Reusable profile defining scanner configuration.

    Attributes:
        id: Unique profile identifier.
        name: Profile name.
        description: Profile description.
        profile_type: Type of profile.
        organization_id: Owning organization (null for system).
        is_system: Whether this is a system profile.
        is_active: Whether profile is active.
        scanners: List of scanner configurations.
        config: Profile-specific configuration.
        tags: Profile tags.
        version: Profile version.
        created_by: User who created profile.
    """

    __tablename__ = "assessment_profiles"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(255), nullable=False, index=True)
    description = Column(Text, nullable=True)
    profile_type = Column(String(50), nullable=False, index=True)
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=True, index=True)
    is_system = Column(Boolean, default=False, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    scanners = Column(JSON, nullable=False, default=list)
    config = Column(JSON, nullable=True)
    tags = Column(JSON, nullable=True)
    version = Column(Integer, default=1, nullable=False)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)

    # Relationships
    assessments = relationship("Assessment", back_populates="profile")

    __table_args__ = (
        Index("ix_profiles_org_type", "organization_id", "profile_type"),
        Index("ix_profiles_system_active", "is_system", "is_active"),
    )

    @property
    def scanner_types(self) -> list[ScannerType]:
        """Get list of scanner types in this profile.

        Returns:
            List of scanner types.
        """
        if not self.scanners:
            return []
        return [ScannerType(s.get("type")) for s in self.scanners if s.get("type")]

    @property
    def scanner_count(self) -> int:
        """Get number of scanners in profile.

        Returns:
            Scanner count.
        """
        return len(self.scanners) if self.scanners else 0

    def get_scanner_config(self, scanner_type: ScannerType) -> dict[str, Any] | None:
        """Get configuration for a specific scanner.

        Args:
            scanner_type: Scanner type.

        Returns:
            Scanner configuration or None.
        """
        if not self.scanners:
            return None
        for scanner in self.scanners:
            if scanner.get("type") == scanner_type.value:
                return scanner.get("config", {})
        return None

    def has_scanner(self, scanner_type: ScannerType) -> bool:
        """Check if profile includes a scanner type.

        Args:
            scanner_type: Scanner type.

        Returns:
            True if scanner is included.
        """
        return scanner_type in self.scanner_types

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "id": str(self.id),
            "name": self.name,
            "description": self.description,
            "profile_type": self.profile_type,
            "organization_id": str(self.organization_id) if self.organization_id else None,
            "is_system": self.is_system,
            "is_active": self.is_active,
            "scanners": self.scanners,
            "config": self.config,
            "tags": self.tags,
            "version": self.version,
            "created_by": str(self.created_by) if self.created_by else None,
            "scanner_types": [s.value for s in self.scanner_types],
            "scanner_count": self.scanner_count,
        }
