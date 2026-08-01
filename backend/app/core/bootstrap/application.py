"""Application base class for Sentinel SIEM.

Provides the base application class that orchestrates the
application lifecycle: configuration, container setup,
plugin loading, and health monitoring.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from app.core.bootstrap.constants import ApplicationState
from app.core.bootstrap.container import ServiceContainer
from app.core.bootstrap.lifecycle import LifecycleManager
from app.core.bootstrap.plugins import PluginManager
from app.core.bootstrap.health import HealthCheckManager
from app.core.bootstrap.diagnostics import DiagnosticsManager

logger = logging.getLogger("sentinel.bootstrap.application")


class Application:
    """Base application class for Sentinel SIEM.

    Orchestrates the full application lifecycle:
    - Configuration loading
    - Service container setup
    - Plugin discovery and initialization
    - Health monitoring
    - Graceful shutdown

    Example:
        app = Application()
        app.configure(settings)
        await app.startup()
        # ... application running ...
        await app.shutdown()
    """

    def __init__(self) -> None:
        self._state = ApplicationState.CREATED
        self._container = ServiceContainer()
        self._lifecycle = LifecycleManager()
        self._plugins = PluginManager()
        self._health = HealthCheckManager()
        self._diagnostics = DiagnosticsManager()
        self._settings: dict[str, Any] = {}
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
        """Configure the application with settings.

        Args:
            settings: Application configuration dictionary.
        """
        self._settings = dict(settings)
        self._lifecycle.on(
            "configure",
            lambda: None,
            priority=0,
        )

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

    async def startup(self) -> None:
        """Run the application startup sequence.

        1. Emit BEFORE_STARTUP
        2. Build the service container
        3. Discover and load plugins
        4. Initialize plugins
        5. Run health checks
        6. Emit AFTER_STARTUP
        """
        self._state = ApplicationState.STARTING
        self._diagnostics.set_state(ApplicationState.STARTING)
        self._start_time = time.monotonic()

        try:
            # Phase 1: Before startup
            self._diagnostics.start_phase("before_startup")
            await self._lifecycle.emit("before_startup")
            self._diagnostics.end_phase("before_startup")

            # Phase 2: Build container
            self._diagnostics.start_phase("build_container")
            self._container.build()
            self._diagnostics.end_phase("build_container")

            # Phase 3: Discover plugins
            self._diagnostics.start_phase("discover_plugins")
            plugin_types = self._plugins.discover()
            self._diagnostics.end_phase("discover_plugins")

            # Phase 4: Load plugins
            self._diagnostics.start_phase("load_plugins")
            for plugin_type in plugin_types:
                self._plugins.load(plugin_type)
            self._diagnostics.end_phase("load_plugins")

            # Phase 5: Initialize plugins
            self._diagnostics.start_phase("init_plugins")
            await self._plugins.initialize_all(self._container)
            self._diagnostics.end_phase("init_plugins")

            # Phase 6: Run health checks
            self._diagnostics.start_phase("health_checks")
            health_results = await self._health.check_all()
            overall_status = self._health.get_overall_status(health_results)
            self._diagnostics.end_phase("health_checks")

            # Phase 7: After startup
            self._diagnostics.start_phase("after_startup")
            await self._lifecycle.emit("after_startup")
            self._diagnostics.end_phase("after_startup")

            # Update metrics
            total_duration = (time.monotonic() - self._start_time) * 1000
            self._diagnostics.set_total_duration(total_duration)
            self._diagnostics.set_plugin_count(self._plugins.plugin_count)
            self._diagnostics.set_health_check_count(self._health.check_count)

            self._state = ApplicationState.RUNNING
            self._diagnostics.set_state(ApplicationState.RUNNING)

            logger.info(
                "Application started in %.1fms (health: %s)",
                total_duration, overall_status,
            )

        except Exception as e:
            self._state = ApplicationState.FAILED
            self._diagnostics.set_state(ApplicationState.FAILED)
            logger.error("Application startup failed: %s", e)
            await self.shutdown()
            raise

    async def shutdown(self) -> None:
        """Run the application shutdown sequence.

        1. Emit BEFORE_SHUTDOWN
        2. Shutdown plugins
        3. Dispose service container
        4. Emit AFTER_SHUTDOWN
        """
        self._state = ApplicationState.STOPPING
        self._diagnostics.set_state(ApplicationState.STOPPING)

        try:
            await self._lifecycle.emit("before_shutdown")

            await self._plugins.shutdown_all()
            self._container.dispose()

            await self._lifecycle.emit("after_shutdown")

            self._state = ApplicationState.STOPPED
            self._diagnostics.set_state(ApplicationState.STOPPED)

            logger.info("Application shutdown complete")

        except Exception as e:
            self._state = ApplicationState.FAILED
            self._diagnostics.set_state(ApplicationState.FAILED)
            logger.error("Application shutdown failed: %s", e)
            raise

    def get_status(self) -> dict[str, Any]:
        """Get the current application status.

        Returns:
            Dictionary with application status information.
        """
        return {
            "state": self._state,
            "uptime_ms": (
                round((time.monotonic() - self._start_time) * 1000, 2)
                if self._start_time
                else 0
            ),
            "diagnostics": self._diagnostics.get_summary(),
        }
