"""Plugin Repository for Sentinel SIEM.

Implements the plugin repository port using SQLAlchemy.
"""

from __future__ import annotations

import uuid
from typing import AsyncIterator

from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.entities.plugin import Plugin, PluginId
from app.domain.repositories.plugin_repository import PluginRepository
from app.domain.value_objects.plugin_state import PluginState
from app.infrastructure.models.plugin import PluginModel


class SqlAlchemyPluginRepository(PluginRepository):
    """SQLAlchemy implementation of plugin repository."""

    def __init__(self, session: AsyncSession) -> None:
        """Initialize the repository."""
        self._session = session

    async def find_by_id(self, plugin_id: PluginId) -> Plugin | None:
        """Find a plugin by ID."""
        stmt = select(PluginModel).where(
            PluginModel.id == uuid.UUID(str(plugin_id)),
            PluginModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model is None:
            return None

        return self._to_domain(model)

    async def find_by_name(self, name: str) -> Plugin | None:
        """Find a plugin by name."""
        stmt = select(PluginModel).where(
            PluginModel.name == name,
            PluginModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model is None:
            return None

        return self._to_domain(model)

    async def save(self, plugin: Plugin) -> None:
        """Save a plugin."""
        existing_stmt = select(PluginModel).where(
            PluginModel.id == uuid.UUID(str(plugin.id))
        )
        result = await self._session.execute(existing_stmt)
        existing = result.scalar_one_or_none()

        if existing:
            self._update_model(existing, plugin)
        else:
            model = self._to_model(plugin)
            self._session.add(model)

        await self._session.flush()

    async def delete(self, plugin_id: PluginId) -> None:
        """Soft delete a plugin."""
        stmt = select(PluginModel).where(
            PluginModel.id == uuid.UUID(str(plugin_id))
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model:
            model.soft_delete()
            await self._session.flush()

    async def find_all(self) -> AsyncIterator[Plugin]:
        """Find all plugins."""
        stmt = select(PluginModel).where(PluginModel.deleted_at.is_(None))
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield self._to_domain(model)

    async def find_by_state(self, state: PluginState) -> AsyncIterator[Plugin]:
        """Find plugins by state."""
        stmt = select(PluginModel).where(
            PluginModel.state == state.value,
            PluginModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield self._to_domain(model)

    async def find_active(self) -> AsyncIterator[Plugin]:
        """Find all active plugins."""
        stmt = select(PluginModel).where(
            PluginModel.state == "ACTIVE",
            PluginModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield self._to_domain(model)

    async def count(self) -> int:
        """Count total plugins."""
        stmt = select(func.count()).select_from(PluginModel).where(
            PluginModel.deleted_at.is_(None)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one()

    async def exists_by_id(self, plugin_id: PluginId) -> bool:
        """Check if a plugin exists."""
        stmt = select(func.count()).select_from(PluginModel).where(
            PluginModel.id == uuid.UUID(str(plugin_id)),
            PluginModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one() > 0

    async def exists_by_name(self, name: str) -> bool:
        """Check if a plugin with name exists."""
        stmt = select(func.count()).select_from(PluginModel).where(
            PluginModel.name == name,
            PluginModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one() > 0

    def _to_domain(self, model: PluginModel) -> Plugin:
        """Convert ORM model to domain entity."""
        state_map = {
            "INACTIVE": PluginState.inactive(),
            "LOADING": PluginState.loading(),
            "ACTIVE": PluginState.active(),
            "PAUSED": PluginState.paused(),
            "ERROR": PluginState.error(),
            "DISABLED": PluginState.disabled(),
        }
        state = state_map.get(model.state, PluginState.inactive())

        plugin = Plugin(
            id=PluginId(str(model.id)),
            name=model.name,
            version=model.version,
            description=model.description or "",
            state=state,
            config=model.config_json or {},
            dependencies=model.dependencies_json or [],
            error_message=model.error_message,
            loaded_at=model.loaded_at,
            last_error_at=model.last_error_at,
            created_at=model.created_at,
            updated_at=model.updated_at,
        )
        plugin._version = model.version
        return plugin

    def _to_model(self, entity: Plugin) -> PluginModel:
        """Convert domain entity to ORM model."""
        return PluginModel(
            id=uuid.UUID(str(entity.id)),
            name=entity.name,
            version=entity.version,
            description=entity.description,
            state=entity.state.value,
            config_json=entity.config if entity.config else None,
            dependencies_json=entity.dependencies if entity.dependencies else None,
            error_message=entity.error_message,
            loaded_at=entity.loaded_at,
            last_error_at=entity.last_error_at,
            created_at=entity.created_at,
            updated_at=entity.updated_at,
            version=entity.version,
        )

    def _update_model(self, model: PluginModel, entity: Plugin) -> None:
        """Update ORM model from domain entity."""
        model.name = entity.name
        model.version = entity.version
        model.description = entity.description
        model.state = entity.state.value
        model.config_json = entity.config if entity.config else None
        model.dependencies_json = entity.dependencies if entity.dependencies else None
        model.error_message = entity.error_message
        model.loaded_at = entity.loaded_at
        model.last_error_at = entity.last_error_at
        model.updated_at = entity.updated_at
        model.version = entity.version
