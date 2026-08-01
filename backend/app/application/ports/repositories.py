"""Repository Ports for Sentinel SIEM.

Repository interfaces that define persistence contracts.
Implementations are provided by the infrastructure layer.
No infrastructure dependencies.

Example:
    class AssessmentRepositoryPort(ABC):
        @abstractmethod
        async def find_by_id(self, id: AssessmentId) -> Assessment | None: ...
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, AsyncIterator

from app.domain.entities.assessment import Assessment, AssessmentId
from app.domain.entities.asset import Asset, AssetId
from app.domain.entities.finding import Finding, FindingId
from app.domain.entities.report import Report, ReportId
from app.domain.entities.plugin import Plugin, PluginId
from app.domain.entities.organization import Organization, OrganizationId
from app.domain.value_objects.finding_status import FindingStatus


class AssessmentRepositoryPort(ABC):
    """Port for assessment persistence."""

    @abstractmethod
    async def find_by_id(self, assessment_id: AssessmentId) -> Assessment | None:
        """Find an assessment by ID."""
        ...

    @abstractmethod
    async def save(self, assessment: Assessment) -> None:
        """Save an assessment."""
        ...

    @abstractmethod
    async def delete(self, assessment_id: AssessmentId) -> None:
        """Delete an assessment."""
        ...

    @abstractmethod
    async def find_all(self) -> AsyncIterator[Assessment]:
        """Find all assessments."""
        ...

    @abstractmethod
    async def find_by_status(self, status: str) -> AsyncIterator[Assessment]:
        """Find assessments by status."""
        ...

    @abstractmethod
    async def count(self) -> int:
        """Count total assessments."""
        ...


class AssetRepositoryPort(ABC):
    """Port for asset persistence."""

    @abstractmethod
    async def find_by_id(self, asset_id: AssetId) -> Asset | None:
        """Find an asset by ID."""
        ...

    @abstractmethod
    async def save(self, asset: Asset) -> None:
        """Save an asset."""
        ...

    @abstractmethod
    async def delete(self, asset_id: AssetId) -> None:
        """Delete an asset."""
        ...

    @abstractmethod
    async def find_all(self) -> AsyncIterator[Asset]:
        """Find all assets."""
        ...

    @abstractmethod
    async def find_critical(self) -> AsyncIterator[Asset]:
        """Find all critical assets."""
        ...

    @abstractmethod
    async def count(self) -> int:
        """Count total assets."""
        ...


class FindingRepositoryPort(ABC):
    """Port for finding persistence."""

    @abstractmethod
    async def find_by_id(self, finding_id: FindingId) -> Finding | None:
        """Find a finding by ID."""
        ...

    @abstractmethod
    async def save(self, finding: Finding) -> None:
        """Save a finding."""
        ...

    @abstractmethod
    async def delete(self, finding_id: FindingId) -> None:
        """Delete a finding."""
        ...

    @abstractmethod
    async def find_all(self) -> AsyncIterator[Finding]:
        """Find all findings."""
        ...

    @abstractmethod
    async def find_by_status(self, status: FindingStatus) -> AsyncIterator[Finding]:
        """Find findings by status."""
        ...

    @abstractmethod
    async def count(self) -> int:
        """Count total findings."""
        ...


class ReportRepositoryPort(ABC):
    """Port for report persistence."""

    @abstractmethod
    async def find_by_id(self, report_id: ReportId) -> Report | None:
        """Find a report by ID."""
        ...

    @abstractmethod
    async def save(self, report: Report) -> None:
        """Save a report."""
        ...

    @abstractmethod
    async def delete(self, report_id: ReportId) -> None:
        """Delete a report."""
        ...

    @abstractmethod
    async def find_all(self) -> AsyncIterator[Report]:
        """Find all reports."""
        ...

    @abstractmethod
    async def count(self) -> int:
        """Count total reports."""
        ...


class PluginRepositoryPort(ABC):
    """Port for plugin persistence."""

    @abstractmethod
    async def find_by_id(self, plugin_id: PluginId) -> Plugin | None:
        """Find a plugin by ID."""
        ...

    @abstractmethod
    async def find_by_name(self, name: str) -> Plugin | None:
        """Find a plugin by name."""
        ...

    @abstractmethod
    async def save(self, plugin: Plugin) -> None:
        """Save a plugin."""
        ...

    @abstractmethod
    async def delete(self, plugin_id: PluginId) -> None:
        """Delete a plugin."""
        ...

    @abstractmethod
    async def find_all(self) -> AsyncIterator[Plugin]:
        """Find all plugins."""
        ...

    @abstractmethod
    async def count(self) -> int:
        """Count total plugins."""
        ...


class OrganizationRepositoryPort(ABC):
    """Port for organization persistence."""

    @abstractmethod
    async def find_by_id(self, organization_id: OrganizationId) -> Organization | None:
        """Find an organization by ID."""
        ...

    @abstractmethod
    async def save(self, organization: Organization) -> None:
        """Save an organization."""
        ...

    @abstractmethod
    async def delete(self, organization_id: OrganizationId) -> None:
        """Delete an organization."""
        ...

    @abstractmethod
    async def find_all(self) -> AsyncIterator[Organization]:
        """Find all organizations."""
        ...

    @abstractmethod
    async def count(self) -> int:
        """Count total organizations."""
        ...
