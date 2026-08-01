"""Report Repository for Sentinel SIEM.

Implements the report repository port using SQLAlchemy.
"""

from __future__ import annotations

import uuid
from typing import AsyncIterator

from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.entities.report import Report, ReportId
from app.domain.repositories.report_repository import ReportRepository
from app.domain.value_objects.report_type import ReportType
from app.infrastructure.models.report import ReportModel
from app.infrastructure.mappers.report_mapper import ReportMapper


class SqlAlchemyReportRepository(ReportRepository):
    """SQLAlchemy implementation of report repository."""

    def __init__(self, session: AsyncSession) -> None:
        """Initialize the repository."""
        self._session = session

    async def find_by_id(self, report_id: ReportId) -> Report | None:
        """Find a report by ID."""
        stmt = select(ReportModel).where(
            ReportModel.id == uuid.UUID(str(report_id)),
            ReportModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model is None:
            return None

        return ReportMapper.to_domain(model)

    async def save(self, report: Report) -> None:
        """Save a report."""
        existing_stmt = select(ReportModel).where(
            ReportModel.id == uuid.UUID(str(report.id))
        )
        result = await self._session.execute(existing_stmt)
        existing = result.scalar_one_or_none()

        if existing:
            ReportMapper.update_model(existing, report)
        else:
            model = ReportMapper.to_model(report)
            self._session.add(model)

        await self._session.flush()

    async def delete(self, report_id: ReportId) -> None:
        """Soft delete a report."""
        stmt = select(ReportModel).where(
            ReportModel.id == uuid.UUID(str(report_id))
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model:
            model.soft_delete()
            await self._session.flush()

    async def find_all(self) -> AsyncIterator[Report]:
        """Find all reports."""
        stmt = select(ReportModel).where(ReportModel.deleted_at.is_(None))
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield ReportMapper.to_domain(model)

    async def find_by_type(self, report_type: ReportType) -> AsyncIterator[Report]:
        """Find reports by type."""
        stmt = select(ReportModel).where(
            ReportModel.report_type == report_type.value,
            ReportModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield ReportMapper.to_domain(model)

    async def find_by_status(self, status: str) -> AsyncIterator[Report]:
        """Find reports by status."""
        stmt = select(ReportModel).where(
            ReportModel.status == status,
            ReportModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield ReportMapper.to_domain(model)

    async def find_pending_approval(self) -> AsyncIterator[Report]:
        """Find reports pending approval."""
        stmt = select(ReportModel).where(
            ReportModel.status == "GENERATED",
            ReportModel.is_approved == False,
            ReportModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield ReportMapper.to_domain(model)

    async def count(self) -> int:
        """Count total reports."""
        stmt = select(func.count()).select_from(ReportModel).where(
            ReportModel.deleted_at.is_(None)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one()

    async def exists_by_id(self, report_id: ReportId) -> bool:
        """Check if a report exists."""
        stmt = select(func.count()).select_from(ReportModel).where(
            ReportModel.id == uuid.UUID(str(report_id)),
            ReportModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one() > 0
