"""PluginRepository port for Sentinel SIEM.

Repository interface for plugin persistence.
No infrastructure dependencies - this is a port only.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import AsyncIterator

from app.domain.entities.plugin import Plugin, PluginId
from app.domain.value_objects.plugin_state import PluginState


class PluginRepository(ABC):
    """Repository interface for plugins.

    This is a port - the infrastructure layer provides
    the actual implementation.
    """

    @abstractmethod
    async def find_by_id(self, plugin_id: PluginId) -> Plugin | None:
        """Find a plugin by ID."""
        ...

    @abstractmethod
    async def find_by_name(self, name: str) -> Plugin | None:
        """Find a plugin by name."""
        ...

    @abstractmethod
    async def save(self, plugin: Plugin) -> None:
        """Save a plugin."""
        ...

    @abstractmethod
    async def delete(self, plugin_id: PluginId) -> None:
        """Delete a plugin."""
        ...

    @abstractmethod
    async def find_all(self) -> AsyncIterator[Plugin]:
        """Find all plugins."""
        ...

    @abstractmethod
    async def find_by_state(self, state: PluginState) -> AsyncIterator[Plugin]:
        """Find plugins by state."""
        ...

    @abstractmethod
    async def find_active(self) -> AsyncIterator[Plugin]:
        """Find all active plugins."""
        ...

    @abstractmethod
    async def count(self) -> int:
        """Count total plugins."""
        ...

    @abstractmethod
    async def exists_by_id(self, plugin_id: PluginId) -> bool:
        """Check if a plugin exists."""
        ...

    @abstractmethod
    async def exists_by_name(self, name: str) -> bool:
        """Check if a plugin with name exists."""
        ...
