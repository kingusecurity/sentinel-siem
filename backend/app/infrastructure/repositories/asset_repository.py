"""Asset Repository for Sentinel SIEM.

Implements the asset repository port using SQLAlchemy.
"""

from __future__ import annotations

import uuid
from typing import AsyncIterator

from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.entities.asset import Asset, AssetId
from app.domain.repositories.asset_repository import AssetRepository
from app.domain.value_objects.hostname import Hostname
from app.domain.value_objects.ip_address import IPAddress
from app.infrastructure.models.asset import AssetModel
from app.infrastructure.mappers.asset_mapper import AssetMapper


class SqlAlchemyAssetRepository(AssetRepository):
    """SQLAlchemy implementation of asset repository."""

    def __init__(self, session: AsyncSession) -> None:
        """Initialize the repository."""
        self._session = session

    async def find_by_id(self, asset_id: AssetId) -> Asset | None:
        """Find an asset by ID."""
        stmt = select(AssetModel).where(
            AssetModel.id == uuid.UUID(str(asset_id)),
            AssetModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model is None:
            return None

        return AssetMapper.to_domain(model)

    async def save(self, asset: Asset) -> None:
        """Save an asset."""
        existing_stmt = select(AssetModel).where(
            AssetModel.id == uuid.UUID(str(asset.id))
        )
        result = await self._session.execute(existing_stmt)
        existing = result.scalar_one_or_none()

        if existing:
            AssetMapper.update_model(existing, asset)
        else:
            model = AssetMapper.to_model(asset)
            self._session.add(model)

        await self._session.flush()

    async def delete(self, asset_id: AssetId) -> None:
        """Soft delete an asset."""
        stmt = select(AssetModel).where(
            AssetModel.id == uuid.UUID(str(asset_id))
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model:
            model.soft_delete()
            await self._session.flush()

    async def find_all(self) -> AsyncIterator[Asset]:
        """Find all assets."""
        stmt = select(AssetModel).where(AssetModel.deleted_at.is_(None))
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield AssetMapper.to_domain(model)

    async def find_by_hostname(self, hostname: Hostname) -> Asset | None:
        """Find an asset by hostname."""
        stmt = select(AssetModel).where(
            AssetModel.hostname == str(hostname),
            AssetModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model is None:
            return None

        return AssetMapper.to_domain(model)

    async def find_by_ip(self, ip_address: IPAddress) -> Asset | None:
        """Find an asset by IP address."""
        stmt = select(AssetModel).where(
            AssetModel.ip_address == str(ip_address),
            AssetModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model is None:
            return None

        return AssetMapper.to_domain(model)

    async def find_critical(self) -> AsyncIterator[Asset]:
        """Find all critical assets."""
        stmt = select(AssetModel).where(
            AssetModel.is_critical == True,
            AssetModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield AssetMapper.to_domain(model)

    async def count(self) -> int:
        """Count total assets."""
        stmt = select(func.count()).select_from(AssetModel).where(
            AssetModel.deleted_at.is_(None)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one()

    async def exists_by_id(self, asset_id: AssetId) -> bool:
        """Check if an asset exists."""
        stmt = select(func.count()).select_from(AssetModel).where(
            AssetModel.id == uuid.UUID(str(asset_id)),
            AssetModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one() > 0
