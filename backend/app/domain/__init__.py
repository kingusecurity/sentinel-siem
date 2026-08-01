"""Domain Layer for Sentinel SIEM.

Pure business logic with zero infrastructure dependencies.

This package contains:
- Common building blocks (Entity, ValueObject, DomainEvent, etc.)
- Business entities (Assessment, Asset, Finding, Report, etc.)
- Value objects (Email, Hostname, Severity, RiskScore, etc.)
- Domain events (AssessmentCreated, FindingDiscovered, etc.)
- Repository ports (interfaces only)
- Domain services (RiskCalculation, FindingCorrelation, etc.)
- Specifications (ActiveAsset, CriticalFinding, etc.)
- Factories (AssessmentFactory, AssetFactory, etc.)
"""

from app.domain.common import (
    Entity,
    AggregateRoot,
    ValueObject,
    DomainEvent,
    Identifier,
    Specification,
    Factory,
    Result,
    ResultFactory,
    Money,
)

from app.domain.entities import (
    Assessment,
    AssessmentId,
    Asset,
    AssetId,
    Finding,
    FindingId,
    Report,
    ReportId,
    User,
    UserId,
    UserRole,
    Plugin,
    PluginId,
    Organization,
    OrganizationId,
    License,
    LicenseId,
    LicenseType,
)

from app.domain.value_objects import (
    Email,
    Hostname,
    IPAddress,
    MACAddress,
    Port,
    Severity,
    RiskScore,
    AssetType,
    AssetCategory,
    FindingStatus,
    ReportType,
    PluginState,
)

from app.domain.events import (
    AssessmentCreated,
    AssessmentCompleted,
    FindingDiscovered,
    FindingResolved,
    ReportGenerated,
    PluginLoaded,
)

from app.domain.repositories import (
    AssessmentRepository,
    AssetRepository,
    FindingRepository,
    ReportRepository,
    PluginRepository,
    OrganizationRepository,
)

from app.domain.services import (
    RiskCalculationService,
    SeverityCalculationService,
    FindingCorrelationService,
    ReportGenerationService,
)

from app.domain.specifications import (
    ActiveAssetSpec,
    CriticalFindingSpec,
    CompletedAssessmentSpec,
)

from app.domain.factories import (
    AssessmentFactory,
    AssetFactory,
    FindingFactory,
    ReportFactory,
)

__all__ = [
    # Common
    "Entity",
    "AggregateRoot",
    "ValueObject",
    "DomainEvent",
    "Identifier",
    "Specification",
    "Factory",
    "Result",
    "ResultFactory",
    "Money",
    # Entities
    "Assessment",
    "AssessmentId",
    "Asset",
    "AssetId",
    "Finding",
    "FindingId",
    "Report",
    "ReportId",
    "User",
    "UserId",
    "UserRole",
    "Plugin",
    "PluginId",
    "Organization",
    "OrganizationId",
    "License",
    "LicenseId",
    "LicenseType",
    # Value Objects
    "Email",
    "Hostname",
    "IPAddress",
    "MACAddress",
    "Port",
    "Severity",
    "RiskScore",
    "AssetType",
    "AssetCategory",
    "FindingStatus",
    "ReportType",
    "PluginState",
    # Events
    "AssessmentCreated",
    "AssessmentCompleted",
    "FindingDiscovered",
    "FindingResolved",
    "ReportGenerated",
    "PluginLoaded",
    # Repositories
    "AssessmentRepository",
    "AssetRepository",
    "FindingRepository",
    "ReportRepository",
    "PluginRepository",
    "OrganizationRepository",
    # Services
    "RiskCalculationService",
    "SeverityCalculationService",
    "FindingCorrelationService",
    "ReportGenerationService",
    # Specifications
    "ActiveAssetSpec",
    "CriticalFindingSpec",
    "CompletedAssessmentSpec",
    # Factories
    "AssessmentFactory",
    "AssetFactory",
    "FindingFactory",
    "ReportFactory",
]
