"""Assessment Repository for Sentinel SIEM.

Implements the assessment repository port using SQLAlchemy.
"""

from __future__ import annotations

import uuid
from typing import AsyncIterator

from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.entities.assessment import Assessment, AssessmentId
from app.domain.repositories.assessment_repository import AssessmentRepository
from app.infrastructure.models.assessment import AssessmentModel
from app.infrastructure.mappers.assessment_mapper import AssessmentMapper


class SqlAlchemyAssessmentRepository(AssessmentRepository):
    """SQLAlchemy implementation of assessment repository."""

    def __init__(self, session: AsyncSession) -> None:
        """Initialize the repository.

        Args:
            session: The database session.
        """
        self._session = session

    async def find_by_id(self, assessment_id: AssessmentId) -> Assessment | None:
        """Find an assessment by ID."""
        stmt = select(AssessmentModel).where(
            AssessmentModel.id == uuid.UUID(str(assessment_id)),
            AssessmentModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model is None:
            return None

        return AssessmentMapper.to_domain(model)

    async def save(self, assessment: Assessment) -> None:
        """Save an assessment."""
        existing_stmt = select(AssessmentModel).where(
            AssessmentModel.id == uuid.UUID(str(assessment.id))
        )
        result = await self._session.execute(existing_stmt)
        existing = result.scalar_one_or_none()

        if existing:
            AssessmentMapper.update_model(existing, assessment)
        else:
            model = AssessmentMapper.to_model(assessment)
            self._session.add(model)

        await self._session.flush()

    async def delete(self, assessment_id: AssessmentId) -> None:
        """Soft delete an assessment."""
        stmt = select(AssessmentModel).where(
            AssessmentModel.id == uuid.UUID(str(assessment_id))
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model:
            model.soft_delete()
            await self._session.flush()

    async def find_all(self) -> AsyncIterator[Assessment]:
        """Find all assessments."""
        stmt = select(AssessmentModel).where(
            AssessmentModel.deleted_at.is_(None)
        )
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield AssessmentMapper.to_domain(model)

    async def find_by_status(self, status: str) -> AsyncIterator[Assessment]:
        """Find assessments by status."""
        stmt = select(AssessmentModel).where(
            AssessmentModel.status == status,
            AssessmentModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield AssessmentMapper.to_domain(model)

    async def count(self) -> int:
        """Count total assessments."""
        stmt = select(func.count()).select_from(AssessmentModel).where(
            AssessmentModel.deleted_at.is_(None)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one()

    async def exists_by_id(self, assessment_id: AssessmentId) -> bool:
        """Check if an assessment exists."""
        stmt = select(func.count()).select_from(AssessmentModel).where(
            AssessmentModel.id == uuid.UUID(str(assessment_id)),
            AssessmentModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one() > 0
