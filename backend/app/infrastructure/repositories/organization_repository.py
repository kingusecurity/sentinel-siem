"""Organization Repository for Sentinel SIEM.

Implements the organization repository port using SQLAlchemy.
"""

from __future__ import annotations

import uuid
from typing import AsyncIterator

from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.entities.organization import Organization, OrganizationId
from app.domain.repositories.organization_repository import OrganizationRepository
from app.infrastructure.models.organization import OrganizationModel


class SqlAlchemyOrganizationRepository(OrganizationRepository):
    """SQLAlchemy implementation of organization repository."""

    def __init__(self, session: AsyncSession) -> None:
        """Initialize the repository."""
        self._session = session

    async def find_by_id(self, organization_id: OrganizationId) -> Organization | None:
        """Find an organization by ID."""
        stmt = select(OrganizationModel).where(
            OrganizationModel.id == uuid.UUID(str(organization_id)),
            OrganizationModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model is None:
            return None

        return self._to_domain(model)

    async def save(self, organization: Organization) -> None:
        """Save an organization."""
        existing_stmt = select(OrganizationModel).where(
            OrganizationModel.id == uuid.UUID(str(organization.id))
        )
        result = await self._session.execute(existing_stmt)
        existing = result.scalar_one_or_none()

        if existing:
            self._update_model(existing, organization)
        else:
            model = self._to_model(organization)
            self._session.add(model)

        await self._session.flush()

    async def delete(self, organization_id: OrganizationId) -> None:
        """Soft delete an organization."""
        stmt = select(OrganizationModel).where(
            OrganizationModel.id == uuid.UUID(str(organization_id))
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model:
            model.soft_delete()
            await self._session.flush()

    async def find_all(self) -> AsyncIterator[Organization]:
        """Find all organizations."""
        stmt = select(OrganizationModel).where(OrganizationModel.deleted_at.is_(None))
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield self._to_domain(model)

    async def find_active(self) -> AsyncIterator[Organization]:
        """Find all active organizations."""
        stmt = select(OrganizationModel).where(
            OrganizationModel.is_active == True,
            OrganizationModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield self._to_domain(model)

    async def count(self) -> int:
        """Count total organizations."""
        stmt = select(func.count()).select_from(OrganizationModel).where(
            OrganizationModel.deleted_at.is_(None)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one()

    async def exists_by_id(self, organization_id: OrganizationId) -> bool:
        """Check if an organization exists."""
        stmt = select(func.count()).select_from(OrganizationModel).where(
            OrganizationModel.id == uuid.UUID(str(organization_id)),
            OrganizationModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one() > 0

    async def exists_by_name(self, name: str) -> bool:
        """Check if an organization with name exists."""
        stmt = select(func.count()).select_from(OrganizationModel).where(
            OrganizationModel.name == name,
            OrganizationModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one() > 0

    def _to_domain(self, model: OrganizationModel) -> Organization:
        """Convert ORM model to domain entity."""
        from app.domain.value_objects.email import Email

        contact_email = Email(model.contact_email) if model.contact_email else None

        organization = Organization(
            id=OrganizationId(str(model.id)),
            name=model.name,
            description=model.description or "",
            contact_email=contact_email,
            settings=model.settings_json or {},
            is_active=model.is_active,
            created_at=model.created_at,
            updated_at=model.updated_at,
        )
        organization._version = model.version
        return organization

    def _to_model(self, entity: Organization) -> OrganizationModel:
        """Convert domain entity to ORM model."""
        return OrganizationModel(
            id=uuid.UUID(str(entity.id)),
            name=entity.name,
            description=entity.description,
            contact_email=str(entity.contact_email) if entity.contact_email else None,
            settings_json=entity.settings if entity.settings else None,
            is_active=entity.is_active,
            created_at=entity.created_at,
            updated_at=entity.updated_at,
            version=entity.version,
        )

    def _update_model(self, model: OrganizationModel, entity: Organization) -> None:
        """Update ORM model from domain entity."""
        model.name = entity.name
        model.description = entity.description
        model.contact_email = str(entity.contact_email) if entity.contact_email else None
        model.settings_json = entity.settings if entity.settings else None
        model.is_active = entity.is_active
        model.updated_at = entity.updated_at
        model.version = entity.version
