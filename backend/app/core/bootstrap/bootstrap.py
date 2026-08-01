"""Bootstrap pipeline for Sentinel SIEM.

Orchestrates the complete application bootstrap: settings,
container, plugins, health, and lifecycle.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from app.core.bootstrap.constants import ApplicationState
from app.core.bootstrap.container import ServiceContainer
from app.core.bootstrap.lifecycle import LifecycleManager
from app.core.bootstrap.plugins import PluginManager
from app.core.bootstrap.health import HealthCheckManager
from app.core.bootstrap.diagnostics import DiagnosticsManager
from app.core.bootstrap.startup import StartupManager
from app.core.bootstrap.shutdown import ShutdownManager

logger = logging.getLogger("sentinel.bootstrap")


class Bootstrap:
    """Orchestrates the full application bootstrap.

    Coordinates all bootstrap components to start and
    stop the application cleanly.

    Example:
        bootstrap = Bootstrap()
        bootstrap.configure(settings)
        await bootstrap.startup()
        # ... running ...
        await bootstrap.shutdown()
    """

    def __init__(self) -> None:
        self._settings: dict[str, Any] = {}
        self._container = ServiceContainer()
        self._lifecycle = LifecycleManager()
        self._plugins = PluginManager()
        self._health = HealthCheckManager()
        self._diagnostics = DiagnosticsManager()
        self._startup = StartupManager(self._diagnostics)
        self._shutdown = ShutdownManager(self._diagnostics)
        self._state = ApplicationState.CREATED
        self._start_time: float | None = None

    @property
    def state(self) -> str:
        return self._state

    @property
    def container(self) -> ServiceContainer:
        return self._container

    @property
    def lifecycle(self) -> LifecycleManager:
        return self._lifecycle

    @property
    def plugins(self) -> PluginManager:
        return self._plugins

    @property
    def health(self) -> HealthCheckManager:
        return self._health

    @property
    def diagnostics(self) -> DiagnosticsManager:
        return self._diagnostics

    def configure(self, settings: dict[str, Any]) -> None:
        """Configure the bootstrap with settings."""
        self._settings = dict(settings)

    def add_plugin_scan_path(self, path: str) -> None:
        """Add a package path for plugin discovery."""
        self._plugins.add_scan_path(path)

    def register_health_check(
        self,
        name: str,
        func: Any,
        priority: int = 100,
    ) -> None:
        """Register a health check."""
        self._health.add(name, func, priority)

    def register_lifecycle_callback(
        self,
        event: str,
        callback: Any,
        priority: int = 100,
    ) -> None:
        """Register a lifecycle callback."""
        self._lifecycle.on(event, callback, priority=priority)

    async def startup(self) -> None:
        """Run the complete startup sequence."""
        self._state = ApplicationState.STARTING
        self._diagnostics.set_state(ApplicationState.STARTING)
        self._start_time = time.monotonic()

        try:
            await self._startup.run(
                self._settings,
                self._container,
                self._plugins,
                self._health,
                self._lifecycle,
            )
            self._state = ApplicationState.RUNNING
            self._diagnostics.set_state(ApplicationState.RUNNING)
        except Exception as e:
            self._state = ApplicationState.FAILED
            self._diagnostics.set_state(ApplicationState.FAILED)
            logger.error("Bootstrap startup failed: %s", e)
            await self.shutdown()
            raise

    async def shutdown(self) -> None:
        """Run the complete shutdown sequence."""
        self._state = ApplicationState.STOPPING
        self._diagnostics.set_state(ApplicationState.STOPPING)

        try:
            await self._shutdown.run(
                self._container,
                self._plugins,
                self._lifecycle,
            )
            self._state = ApplicationState.STOPPED
            self._diagnostics.set_state(ApplicationState.STOPPED)
        except Exception as e:
            self._state = ApplicationState.FAILED
            self._diagnostics.set_state(ApplicationState.FAILED)
            logger.error("Bootstrap shutdown failed: %s", e)
            raise

    def get_status(self) -> dict[str, Any]:
        """Get the current bootstrap status."""
        return {
            "state": self._state,
            "uptime_ms": (
                round((time.monotonic() - self._start_time) * 1000, 2)
                if self._start_time
                else 0
            ),
            "diagnostics": self._diagnostics.get_summary(),
        }
