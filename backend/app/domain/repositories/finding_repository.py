"""FindingRepository port for Sentinel SIEM.

Repository interface for finding persistence.
No infrastructure dependencies - this is a port only.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import AsyncIterator

from app.domain.entities.finding import Finding, FindingId
from app.domain.entities.assessment import AssessmentId
from app.domain.entities.asset import AssetId
from app.domain.value_objects.severity import Severity
from app.domain.value_objects.finding_status import FindingStatus


class FindingRepository(ABC):
    """Repository interface for findings.

    This is a port - the infrastructure layer provides
    the actual implementation.
    """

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
    async def find_by_assessment(self, assessment_id: AssessmentId) -> AsyncIterator[Finding]:
        """Find findings by assessment."""
        ...

    @abstractmethod
    async def find_by_asset(self, asset_id: AssetId) -> AsyncIterator[Finding]:
        """Find findings by asset."""
        ...

    @abstractmethod
    async def find_by_severity(self, severity: Severity) -> AsyncIterator[Finding]:
        """Find findings by severity."""
        ...

    @abstractmethod
    async def find_by_status(self, status: FindingStatus) -> AsyncIterator[Finding]:
        """Find findings by status."""
        ...

    @abstractmethod
    async def find_open(self) -> AsyncIterator[Finding]:
        """Find all open findings."""
        ...

    @abstractmethod
    async def find_critical(self) -> AsyncIterator[Finding]:
        """Find all critical findings."""
        ...

    @abstractmethod
    async def count(self) -> int:
        """Count total findings."""
        ...

    @abstractmethod
    async def count_by_status(self, status: FindingStatus) -> int:
        """Count findings by status."""
        ...

    @abstractmethod
    async def exists_by_id(self, finding_id: FindingId) -> bool:
        """Check if a finding exists."""
        ...
