"""SQLAlchemy Unit of Work for Sentinel SIEM.

Implements the Unit of Work pattern using SQLAlchemy.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.application.unit_of_work.unit_of_work import IUnitOfWork
from app.domain.repositories.assessment_repository import AssessmentRepository
from app.domain.repositories.asset_repository import AssetRepository
from app.domain.repositories.finding_repository import FindingRepository
from app.domain.repositories.report_repository import ReportRepository
from app.domain.repositories.plugin_repository import PluginRepository
from app.domain.repositories.organization_repository import OrganizationRepository
from app.infrastructure.repositories.assessment_repository import SqlAlchemyAssessmentRepository
from app.infrastructure.repositories.asset_repository import SqlAlchemyAssetRepository
from app.infrastructure.repositories.finding_repository import SqlAlchemyFindingRepository
from app.infrastructure.repositories.report_repository import SqlAlchemyReportRepository
from app.infrastructure.repositories.plugin_repository import SqlAlchemyPluginRepository
from app.infrastructure.repositories.organization_repository import SqlAlchemyOrganizationRepository


class SqlAlchemyUnitOfWork(IUnitOfWork):
    """SQLAlchemy implementation of Unit of Work.

    Manages transaction boundaries and repository access.

    Example:
        async with unit_of_work:
            assessment = await unit_of_work.assessments.find_by_id(id)
            assessment.start()
            await unit_of_work.assessments.save(assessment)
            await unit_of_work.commit()
    """

    def __init__(self, session_factory: Any) -> None:
        """Initialize the Unit of Work.

        Args:
            session_factory: SQLAlchemy session factory.
        """
        self._session_factory = session_factory
        self._session: AsyncSession | None = None
        self._assessments: SqlAlchemyAssessmentRepository | None = None
        self._assets: SqlAlchemyAssetRepository | None = None
        self._findings: SqlAlchemyFindingRepository | None = None
        self._reports: SqlAlchemyReportRepository | None = None
        self._plugins: SqlAlchemyPluginRepository | None = None
        self._organizations: SqlAlchemyOrganizationRepository | None = None

    async def begin(self) -> None:
        """Begin a new transaction."""
        self._session = self._session_factory()
        self._assessments = SqlAlchemyAssessmentRepository(self._session)
        self._assets = SqlAlchemyAssetRepository(self._session)
        self._findings = SqlAlchemyFindingRepository(self._session)
        self._reports = SqlAlchemyReportRepository(self._session)
        self._plugins = SqlAlchemyPluginRepository(self._session)
        self._organizations = SqlAlchemyOrganizationRepository(self._session)

    async def commit(self) -> None:
        """Commit the current transaction."""
        if self._session:
            await self._session.commit()

    async def rollback(self) -> None:
        """Rollback the current transaction."""
        if self._session:
            await self._session.rollback()

    async def savepoint(self) -> str:
        """Create a savepoint.

        Returns:
            The savepoint identifier.
        """
        if self._session:
            result = await self._session.execute(
                __import__("sqlalchemy").text("SAVEPOINT sp1")
            )
            return "sp1"
        return ""

    async def rollback_to_savepoint(self, savepoint_id: str) -> None:
        """Rollback to a savepoint.

        Args:
            savepoint_id: The savepoint identifier.
        """
        if self._session:
            await self._session.execute(
                __import__("sqlalchemy").text(f"ROLLBACK TO SAVEPOINT {savepoint_id}")
            )

    @property
    def assessments(self) -> AssessmentRepository:
        """Get the assessment repository."""
        if self._assessments is None:
            raise RuntimeError("Unit of Work not initialized")
        return self._assessments

    @property
    def assets(self) -> AssetRepository:
        """Get the asset repository."""
        if self._assets is None:
            raise RuntimeError("Unit of Work not initialized")
        return self._assets

    @property
    def findings(self) -> FindingRepository:
        """Get the finding repository."""
        if self._findings is None:
            raise RuntimeError("Unit of Work not initialized")
        return self._findings

    @property
    def reports(self) -> ReportRepository:
        """Get the report repository."""
        if self._reports is None:
            raise RuntimeError("Unit of Work not initialized")
        return self._reports

    @property
    def plugins(self) -> PluginRepository:
        """Get the plugin repository."""
        if self._plugins is None:
            raise RuntimeError("Unit of Work not initialized")
        return self._plugins

    @property
    def organizations(self) -> OrganizationRepository:
        """Get the organization repository."""
        if self._organizations is None:
            raise RuntimeError("Unit of Work not initialized")
        return self._organizations

    async def __aenter__(self) -> SqlAlchemyUnitOfWork:
        """Async context manager entry."""
        await self.begin()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Async context manager exit."""
        if exc_type is not None:
            await self.rollback()
        else:
            await self.commit()

        if self._session:
            await self._session.close()
