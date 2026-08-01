"""Plugin Application Service for Sentinel SIEM.

Orchestrates plugin operations.
No infrastructure dependencies.

Example:
    service = PluginService(
        plugin_repo=plugin_repo,
        event_publisher=event_publisher
    )
    plugin_id = await service.load_plugin(command)
"""

from __future__ import annotations

from typing import Any

from app.application.common.result import Result, ResultFactory
from app.application.common.pagination import PaginationParams, PagedResult
from app.application.commands.plugin import (
    LoadPluginCommand,
    ActivatePluginCommand,
    DeactivatePluginCommand,
    PausePluginCommand,
    UnloadPluginCommand,
    UpdatePluginConfigCommand,
    DisablePluginCommand,
    ResetPluginErrorCommand,
)
from app.application.queries.plugin import (
    GetPluginByIdQuery,
    ListPluginsQuery,
    GetActivePluginsQuery,
)
from app.domain.entities.plugin import Plugin, PluginId
from app.domain.value_objects.plugin_state import PluginState
from app.domain.repositories.plugin_repository import PluginRepository
from app.domain.events.publisher import EventPublisher


class PluginService:
    """Application service for plugin operations.

    Responsibilities:
    - Coordinate repository access
    - Coordinate domain services
    - Publish events
    - Handle transactions
    """

    def __init__(
        self,
        plugin_repo: PluginRepository,
        event_publisher: EventPublisher,
    ) -> None:
        """Initialize the service.

        Args:
            plugin_repo: The plugin repository port.
            event_publisher: The event publisher port.
        """
        self._plugin_repo = plugin_repo
        self._event_publisher = event_publisher

    async def load_plugin(
        self, command: LoadPluginCommand
    ) -> Result[str]:
        """Load a new plugin.

        Args:
            command: The load plugin command.

        Returns:
            Result with the plugin ID.
        """
        try:
            # Create domain entity
            plugin = Plugin.create(
                name=command.name,
                version=command.version,
                description=command.description,
            )

            # Set configuration
            plugin.config.update(command.config)

            # Save to repository
            await self._plugin_repo.save(plugin)

            return ResultFactory.ok(str(plugin.id))

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def activate_plugin(
        self, command: ActivatePluginCommand
    ) -> Result[None]:
        """Activate a plugin.

        Args:
            command: The activate plugin command.

        Returns:
            Result indicating success or failure.
        """
        try:
            plugin_id = PluginId.from_value(command.plugin_id)
            plugin = await self._plugin_repo.find_by_id(plugin_id)

            if plugin is None:
                return ResultFactory.fail(f"Plugin not found: {command.plugin_id}")

            plugin.activate()
            await self._plugin_repo.save(plugin)

            events = plugin.collect_events()
            for event in events:
                await self._event_publisher.publish(event)

            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def deactivate_plugin(
        self, command: DeactivatePluginCommand
    ) -> Result[None]:
        """Deactivate a plugin.

        Args:
            command: The deactivate plugin command.

        Returns:
            Result indicating success or failure.
        """
        try:
            plugin_id = PluginId.from_value(command.plugin_id)
            plugin = await self._plugin_repo.find_by_id(plugin_id)

            if plugin is None:
                return ResultFactory.fail(f"Plugin not found: {command.plugin_id}")

            plugin.deactivate()
            await self._plugin_repo.save(plugin)

            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def pause_plugin(
        self, command: PausePluginCommand
    ) -> Result[None]:
        """Pause a plugin.

        Args:
            command: The pause plugin command.

        Returns:
            Result indicating success or failure.
        """
        try:
            plugin_id = PluginId.from_value(command.plugin_id)
            plugin = await self._plugin_repo.find_by_id(plugin_id)

            if plugin is None:
                return ResultFactory.fail(f"Plugin not found: {command.plugin_id}")

            plugin.pause()
            await self._plugin_repo.save(plugin)

            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def unload_plugin(
        self, command: UnloadPluginCommand
    ) -> Result[None]:
        """Unload a plugin.

        Args:
            command: The unload plugin command.

        Returns:
            Result indicating success or failure.
        """
        try:
            plugin_id = PluginId.from_value(command.plugin_id)
            await self._plugin_repo.delete(plugin_id)
            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def update_config(
        self, command: UpdatePluginConfigCommand
    ) -> Result[None]:
        """Update plugin configuration.

        Args:
            command: The update config command.

        Returns:
            Result indicating success or failure.
        """
        try:
            plugin_id = PluginId.from_value(command.plugin_id)
            plugin = await self._plugin_repo.find_by_id(plugin_id)

            if plugin is None:
                return ResultFactory.fail(f"Plugin not found: {command.plugin_id}")

            plugin.update_config(command.config)
            await self._plugin_repo.save(plugin)

            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def disable_plugin(
        self, command: DisablePluginCommand
    ) -> Result[None]:
        """Disable a plugin permanently.

        Args:
            command: The disable plugin command.

        Returns:
            Result indicating success or failure.
        """
        try:
            plugin_id = PluginId.from_value(command.plugin_id)
            plugin = await self._plugin_repo.find_by_id(plugin_id)

            if plugin is None:
                return ResultFactory.fail(f"Plugin not found: {command.plugin_id}")

            plugin.disable()
            await self._plugin_repo.save(plugin)

            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def reset_error(
        self, command: ResetPluginErrorCommand
    ) -> Result[None]:
        """Reset a plugin from error state.

        Args:
            command: The reset error command.

        Returns:
            Result indicating success or failure.
        """
        try:
            plugin_id = PluginId.from_value(command.plugin_id)
            plugin = await self._plugin_repo.find_by_id(plugin_id)

            if plugin is None:
                return ResultFactory.fail(f"Plugin not found: {command.plugin_id}")

            # Reset to inactive state
            plugin.state = PluginState.inactive()
            plugin.error_message = None
            await self._plugin_repo.save(plugin)

            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def get_plugin(
        self, query: GetPluginByIdQuery
    ) -> Result[dict | None]:
        """Get a plugin by ID.

        Args:
            query: The get plugin query.

        Returns:
            Result with the plugin data.
        """
        try:
            plugin_id = PluginId.from_value(query.plugin_id)
            plugin = await self._plugin_repo.find_by_id(plugin_id)

            if plugin is None:
                return ResultFactory.ok(None)

            data = {
                "id": str(plugin.id),
                "name": plugin.name,
                "version": plugin.version,
                "description": plugin.description,
                "state": plugin.state.value,
                "is_operational": plugin.state.is_operational,
                "config": plugin.config,
                "error_message": plugin.error_message,
                "loaded_at": plugin.loaded_at.isoformat() if plugin.loaded_at else None,
                "created_at": plugin.created_at.isoformat(),
            }

            return ResultFactory.ok(data)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def list_plugins(
        self, query: ListPluginsQuery
    ) -> Result[PagedResult[dict]]:
        """List plugins with pagination.

        Args:
            query: The list plugins query.

        Returns:
            Result with paginated plugins.
        """
        try:
            plugins = []
            async for plugin in self._plugin_repo.find_all():
                plugins.append({
                    "id": str(plugin.id),
                    "name": plugin.name,
                    "version": plugin.version,
                    "state": plugin.state.value,
                    "is_operational": plugin.state.is_operational,
                    "created_at": plugin.created_at.isoformat(),
                })

            start = query.pagination.offset
            end = start + query.pagination.page_size
            paginated = plugins[start:end]

            result = PagedResult(
                items=paginated,
                total=len(plugins),
                params=query.pagination,
            )

            return ResultFactory.ok(result)

        except Exception as e:
            return ResultFactory.fail(str(e))
