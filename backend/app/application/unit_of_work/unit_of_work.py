"""Unit of Work interface for Sentinel SIEM.

Interfaces for managing transactions and aggregate persistence.
No infrastructure dependencies.

Example:
    async with unit_of_work:
        await unit_of_work.assessment_repo.save(assessment)
        await unit_of_work.commit()
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, AsyncIterator

from app.domain.repositories.assessment_repository import AssessmentRepository
from app.domain.repositories.asset_repository import AssetRepository
from app.domain.repositories.finding_repository import FindingRepository
from app.domain.repositories.report_repository import ReportRepository
from app.domain.repositories.plugin_repository import PluginRepository
from app.domain.repositories.organization_repository import OrganizationRepository


class IUnitOfWork(ABC):
    """Interface for Unit of Work pattern.

    The Unit of Work:
    - Manages transaction boundaries
    - Coordinates repository access
    - Ensures consistency across aggregates
    - Supports commit and rollback

    Usage:
        async with unit_of_work:
            assessment = await unit_of_work.assessments.find_by_id(id)
            assessment.start()
            await unit_of_work.assessments.save(assessment)
            await unit_of_work.commit()
    """

    @property
    @abstractmethod
    def assessments(self) -> AssessmentRepository:
        """Get the assessment repository."""
        ...

    @property
    @abstractmethod
    def assets(self) -> AssetRepository:
        """Get the asset repository."""
        ...

    @property
    @abstractmethod
    def findings(self) -> FindingRepository:
        """Get the finding repository."""
        ...

    @property
    @abstractmethod
    def reports(self) -> ReportRepository:
        """Get the report repository."""
        ...

    @property
    @abstractmethod
    def plugins(self) -> PluginRepository:
        """Get the plugin repository."""
        ...

    @property
    @abstractmethod
    def organizations(self) -> OrganizationRepository:
        """Get the organization repository."""
        ...

    @abstractmethod
    async def commit(self) -> None:
        """Commit the current transaction."""
        ...

    @abstractmethod
    async def rollback(self) -> None:
        """Rollback the current transaction."""
        ...

    @abstractmethod
    async def savepoint(self) -> str:
        """Create a savepoint.

        Returns:
            The savepoint identifier.
        """
        ...

    @abstractmethod
    async def rollback_to_savepoint(self, savepoint_id: str) -> None:
        """Rollback to a savepoint.

        Args:
            savepoint_id: The savepoint identifier.
        """
        ...

    @abstractmethod
    async def begin(self) -> None:
        """Begin a new transaction."""
        ...

    async def __aenter__(self) -> IUnitOfWork:
        """Async context manager entry."""
        await self.begin()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Async context manager exit."""
        if exc_type is not None:
            await self.rollback()
        else:
            await self.commit()
