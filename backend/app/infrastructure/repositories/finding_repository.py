"""Finding Repository for Sentinel SIEM.

Implements the finding repository port using SQLAlchemy.
"""

from __future__ import annotations

import uuid
from typing import AsyncIterator

from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.entities.finding import Finding, FindingId
from app.domain.entities.assessment import AssessmentId
from app.domain.entities.asset import AssetId
from app.domain.repositories.finding_repository import FindingRepository
from app.domain.value_objects.severity import Severity
from app.domain.value_objects.finding_status import FindingStatus
from app.infrastructure.models.finding import FindingModel
from app.infrastructure.mappers.finding_mapper import FindingMapper


class SqlAlchemyFindingRepository(FindingRepository):
    """SQLAlchemy implementation of finding repository."""

    def __init__(self, session: AsyncSession) -> None:
        """Initialize the repository."""
        self._session = session

    async def find_by_id(self, finding_id: FindingId) -> Finding | None:
        """Find a finding by ID."""
        stmt = select(FindingModel).where(
            FindingModel.id == uuid.UUID(str(finding_id)),
            FindingModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model is None:
            return None

        return FindingMapper.to_domain(model)

    async def save(self, finding: Finding) -> None:
        """Save a finding."""
        existing_stmt = select(FindingModel).where(
            FindingModel.id == uuid.UUID(str(finding.id))
        )
        result = await self._session.execute(existing_stmt)
        existing = result.scalar_one_or_none()

        if existing:
            FindingMapper.update_model(existing, finding)
        else:
            model = FindingMapper.to_model(finding)
            self._session.add(model)

        await self._session.flush()

    async def delete(self, finding_id: FindingId) -> None:
        """Soft delete a finding."""
        stmt = select(FindingModel).where(
            FindingModel.id == uuid.UUID(str(finding_id))
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model:
            model.soft_delete()
            await self._session.flush()

    async def find_all(self) -> AsyncIterator[Finding]:
        """Find all findings."""
        stmt = select(FindingModel).where(FindingModel.deleted_at.is_(None))
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield FindingMapper.to_domain(model)

    async def find_by_assessment(self, assessment_id: AssessmentId) -> AsyncIterator[Finding]:
        """Find findings by assessment."""
        stmt = select(FindingModel).where(
            FindingModel.assessment_id == uuid.UUID(str(assessment_id)),
            FindingModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield FindingMapper.to_domain(model)

    async def find_by_asset(self, asset_id: AssetId) -> AsyncIterator[Finding]:
        """Find findings by asset."""
        stmt = select(FindingModel).where(
            FindingModel.asset_id == uuid.UUID(str(asset_id)),
            FindingModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield FindingMapper.to_domain(model)

    async def find_by_severity(self, severity: Severity) -> AsyncIterator[Finding]:
        """Find findings by severity."""
        stmt = select(FindingModel).where(
            FindingModel.severity == severity.value,
            FindingModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield FindingMapper.to_domain(model)

    async def find_by_status(self, status: FindingStatus) -> AsyncIterator[Finding]:
        """Find findings by status."""
        stmt = select(FindingModel).where(
            FindingModel.status == status.value,
            FindingModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield FindingMapper.to_domain(model)

    async def find_open(self) -> AsyncIterator[Finding]:
        """Find all open findings."""
        stmt = select(FindingModel).where(
            FindingModel.status.in_(["OPEN", "IN_PROGRESS"]),
            FindingModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield FindingMapper.to_domain(model)

    async def find_critical(self) -> AsyncIterator[Finding]:
        """Find all critical findings."""
        stmt = select(FindingModel).where(
            FindingModel.severity == 5,  # CRITICAL
            FindingModel.status != "RESOLVED",
            FindingModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield FindingMapper.to_domain(model)

    async def count(self) -> int:
        """Count total findings."""
        stmt = select(func.count()).select_from(FindingModel).where(
            FindingModel.deleted_at.is_(None)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one()

    async def count_by_status(self, status: FindingStatus) -> int:
        """Count findings by status."""
        stmt = select(func.count()).select_from(FindingModel).where(
            FindingModel.status == status.value,
            FindingModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one()

    async def exists_by_id(self, finding_id: FindingId) -> bool:
        """Check if a finding exists."""
        stmt = select(func.count()).select_from(FindingModel).where(
            FindingModel.id == uuid.UUID(str(finding_id)),
            FindingModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one() > 0
