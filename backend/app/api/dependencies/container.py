"""DI Container for Sentinel SIEM.

Dependency injection container setup.
"""

from __future__ import annotations

import logging
from typing import Any
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class Container:
    """Dependency injection container.

    Manages application dependencies and their lifecycles.

    Example:
        container = Container()
        container.register("db_session", get_db_session)
        session = container.resolve("db_session")
    """

    _singletons: dict[str, Any] = field(default_factory=dict)
    _factories: dict[str, Any] = field(default_factory=dict)
    _initialized: bool = False

    def register_singleton(self, name: str, instance: Any) -> None:
        """Register a singleton instance.

        Args:
            name: Dependency name.
            instance: Singleton instance.
        """
        self._singletons[name] = instance

    def register_factory(self, name: str, factory: Any) -> None:
        """Register a factory function.

        Args:
            name: Dependency name.
            factory: Factory function.
        """
        self._factories[name] = factory

    def resolve(self, name: str) -> Any:
        """Resolve a dependency.

        Args:
            name: Dependency name.

        Returns:
            Resolved dependency.

        Raises:
            KeyError: If dependency not found.
        """
        if name in self._singletons:
            return self._singletons[name]

        if name in self._factories:
            return self._factories[name]()

        raise KeyError(f"Dependency '{name}' not registered")

    def has(self, name: str) -> bool:
        """Check if dependency is registered.

        Args:
            name: Dependency name.

        Returns:
            True if registered.
        """
        return name in self._singletons or name in self._factories

    async def initialize(self) -> None:
        """Initialize container with default registrations."""
        if self._initialized:
            return

        logger.info("Initializing DI container")
        # TODO: Register infrastructure dependencies
        self._initialized = True

    async def cleanup(self) -> None:
        """Cleanup container resources."""
        logger.info("Cleaning up DI container")
        self._singletons.clear()
        self._factories.clear()
        self._initialized = False


# Global container instance
_container: Container | None = None


def get_container() -> Container:
    """Get the global DI container.

    Returns:
        Container instance.
    """
    global _container
    if _container is None:
        _container = Container()
    return _container
