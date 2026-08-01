"""Domain entities for Sentinel SIEM.

Core business entities and aggregate roots.
Each entity encapsulates business rules and invariants.

No infrastructure dependencies.
"""

from app.domain.entities.assessment import (
    Assessment,
    AssessmentId,
    AssessmentCreated,
    AssessmentCompleted,
)
from app.domain.entities.asset import Asset, AssetId
from app.domain.entities.finding import Finding, FindingId
from app.domain.entities.report import (
    Report,
    ReportId,
    ReportCreated,
    ReportGenerated,
)
from app.domain.entities.user import User, UserId, UserRole
from app.domain.entities.plugin import (
    Plugin,
    PluginId,
    PluginActivated,
)
from app.domain.entities.organization import Organization, OrganizationId
from app.domain.entities.license import License, LicenseId, LicenseType

__all__ = [
    # Assessment
    "Assessment",
    "AssessmentId",
    "AssessmentCreated",
    "AssessmentCompleted",
    # Asset
    "Asset",
    "AssetId",
    # Finding
    "Finding",
    "FindingId",
    # Report
    "Report",
    "ReportId",
    "ReportCreated",
    "ReportGenerated",
    # User
    "User",
    "UserId",
    "UserRole",
    # Plugin
    "Plugin",
    "PluginId",
    "PluginActivated",
    # Organization
    "Organization",
    "OrganizationId",
    # License
    "License",
    "LicenseId",
    "LicenseType",
]
