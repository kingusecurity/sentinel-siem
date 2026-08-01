"""Plugin management for Sentinel SIEM.

Provides infrastructure for plugin discovery, registration,
validation, and lifecycle management. No plugin implementations —
only the framework.

Design decisions:
- Plugins implement the IPlugin interface
- Plugins are discovered via entry points or scan paths
- Plugin dependencies are validated before initialization
- Plugin lifecycle is managed by the container
- Plugin health is checked alongside application health
"""

from __future__ import annotations

import importlib
import logging
from typing import Any

from app.core.bootstrap.constants import ProviderCategory
from app.core.bootstrap.exceptions import (
    PluginDependencyError,
    PluginDiscoveryError,
    PluginLoadError,
)
from app.core.bootstrap.interfaces import IPlugin, IPluginDiscovery

logger = logging.getLogger("sentinel.bootstrap.plugins")


class PluginManager:
    """Manages plugin discovery, loading, and lifecycle.

    Example:
        manager = PluginManager()
        manager.add_scan_path("app.plugins")
        plugins = manager.discover()
        await manager.initialize_all(container)
    """

    def __init__(self) -> None:
        self._scan_paths: list[str] = []
        self._entry_points: dict[str, str] = {}
        self._plugins: dict[str, IPlugin] = {}
        self._initialized: set[str] = set()

    def add_scan_path(self, path: str) -> None:
        """Add a package path to scan for plugins."""
        if path not in self._scan_paths:
            self._scan_paths.append(path)

    def register_entry_point(self, name: str, module_path: str) -> None:
        """Register a plugin by module entry point."""
        self._entry_points[name] = module_path

    def discover(self) -> list[type[IPlugin]]:
        """Discover available plugins.

        Returns:
            List of discovered plugin types.
        """
        discovered: list[type[IPlugin]] = []

        for path in self._scan_paths:
            try:
                plugins = self._discover_package(path)
                discovered.extend(plugins)
            except Exception as e:
                logger.warning("Plugin discovery failed for %s: %s", path, e)

        for name, module_path in self._entry_points.items():
            try:
                plugin_type = self._load_entry_point(name, module_path)
                if plugin_type is not None:
                    discovered.append(plugin_type)
            except Exception as e:
                logger.warning("Failed to load entry point %s: %s", name, e)

        logger.info("Discovered %d plugins", len(discovered))
        return discovered

    def _discover_package(self, package_path: str) -> list[type[IPlugin]]:
        """Discover plugins in a package."""
        discovered: list[type[IPlugin]] = []

        try:
            package = importlib.import_module(package_path)
        except ImportError as e:
            raise PluginDiscoveryError(package_path, str(e)) from e

        if not hasattr(package, "__path__"):
            return discovered

        import inspect
        from pathlib import Path

        for path_str in package.__path__:
            directory = Path(path_str)
            if not directory.is_dir():
                continue

            for item in directory.iterdir():
                if item.is_file() and item.suffix == ".py":
                    module_name = f"{package_path}.{item.stem}"
                    try:
                        module = importlib.import_module(module_name)
                        for name, obj in inspect.getmembers(module, inspect.isclass):
                            if (
                                issubclass(obj, IPlugin)
                                and obj is not IPlugin
                                and obj.__module__ == module_name
                            ):
                                discovered.append(obj)
                    except ImportError:
                        pass

        return discovered

    def _load_entry_point(self, name: str, module_path: str) -> type[IPlugin] | None:
        """Load a plugin from an entry point."""
        import inspect

        try:
            parts = module_path.rsplit(".", 1)
            if len(parts) != 2:
                return None

            module_path_str, class_name = parts
            module = importlib.import_module(module_path_str)
            cls = getattr(module, class_name, None)

            if cls is not None and inspect.isclass(cls) and issubclass(cls, IPlugin):
                return cls
        except Exception as e:
            logger.warning("Failed to load entry point %s: %s", name, e)

        return None

    def load(self, plugin_type: type[IPlugin]) -> IPlugin:
        """Load a plugin instance.

        Args:
            plugin_type: The plugin class to instantiate.

        Returns:
            The plugin instance.

        Raises:
            PluginLoadError: If the plugin fails to load.
        """
        try:
            plugin = plugin_type()
            self._plugins[plugin.name] = plugin
            return plugin
        except Exception as e:
            raise PluginLoadError(plugin_type.__name__, str(e)) from e

    async def initialize_all(self, container: Any) -> None:
        """Initialize all loaded plugins.

        Validates dependencies before initializing.
        """
        # Check dependencies
        for name, plugin in self._plugins.items():
            if name in self._initialized:
                continue

            for dep in plugin.dependencies:
                if dep not in self._plugins:
                    raise PluginDependencyError(name, dep)
                if dep not in self._initialized:
                    # Dependency not yet initialized
                    raise PluginDependencyError(name, dep)

            try:
                await plugin.initialize(container)
                self._initialized.add(name)
                logger.info("Plugin '%s' initialized", name)
            except Exception as e:
                logger.error("Plugin '%s' initialization failed: %s", name, e)
                raise PluginLoadError(name, str(e)) from e

    async def shutdown_all(self) -> None:
        """Shutdown all initialized plugins (reverse order)."""
        for name in reversed(list(self._plugins.keys())):
            if name in self._initialized:
                try:
                    await self._plugins[name].shutdown()
                    self._initialized.discard(name)
                    logger.info("Plugin '%s' shutdown", name)
                except Exception as e:
                    logger.warning("Plugin '%s' shutdown error: %s", name, e)

    def health_check_all(self) -> dict[str, Any]:
        """Run health checks on all plugins."""
        results: dict[str, Any] = {}
        for name, plugin in self._plugins.items():
            try:
                results[name] = plugin.health_check()
            except Exception as e:
                results[name] = {
                    "status": "unhealthy",
                    "error": str(e),
                }
        return results

    @property
    def plugin_count(self) -> int:
        """Return the number of loaded plugins."""
        return len(self._plugins)

    @property
    def initialized_count(self) -> int:
        """Return the number of initialized plugins."""
        return len(self._initialized)

    def get_plugin(self, name: str) -> IPlugin | None:
        """Get a plugin by name."""
        return self._plugins.get(name)

    def has_plugin(self, name: str) -> bool:
        """Check if a plugin is loaded."""
        return name in self._plugins

    def is_initialized(self, name: str) -> bool:
        """Check if a plugin is initialized."""
        return name in self._initialized
