"""Startup sequence for Sentinel SIEM.

Orchestrates the application startup: configuration loading,
container building, plugin discovery, and health checks.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from app.core.bootstrap.constants import ApplicationState
from app.core.bootstrap.diagnostics import DiagnosticsManager

logger = logging.getLogger("sentinel.bootstrap.startup")


class StartupManager:
    """Manages the application startup sequence.

    Coordinates the startup phases with timing and error handling.

    Example:
        startup = StartupManager(diagnostics)
        await startup.run(settings, container, plugins, health)
    """

    def __init__(self, diagnostics: DiagnosticsManager) -> None:
        self._diagnostics = diagnostics

    async def run(
        self,
        settings: dict[str, Any],
        container: Any,
        plugins: Any,
        health: Any,
        lifecycle: Any,
    ) -> None:
        """Run the complete startup sequence.

        Args:
            settings: Application settings.
            container: The service container.
            plugins: The plugin manager.
            health: The health check manager.
            lifecycle: The lifecycle manager.
        """
        start_time = time.monotonic()

        # Phase 1: Before startup
        self._diagnostics.start_phase("before_startup")
        await lifecycle.emit("before_startup", settings=settings)
        self._diagnostics.end_phase("before_startup")

        # Phase 2: Build container
        self._diagnostics.start_phase("build_container")
        container.build()
        self._diagnostics.end_phase("build_container")

        # Phase 3: Discover plugins
        self._diagnostics.start_phase("discover_plugins")
        plugin_types = plugins.discover()
        self._diagnostics.end_phase("discover_plugins")

        # Phase 4: Load plugins
        self._diagnostics.start_phase("load_plugins")
        for plugin_type in plugin_types:
            plugins.load(plugin_type)
        self._diagnostics.end_phase("load_plugins")

        # Phase 5: Initialize plugins
        self._diagnostics.start_phase("init_plugins")
        await plugins.initialize_all(container)
        self._diagnostics.end_phase("init_plugins")

        # Phase 6: Run health checks
        self._diagnostics.start_phase("health_checks")
        health_results = await health.check_all()
        overall_status = health.get_overall_status(health_results)
        self._diagnostics.end_phase("health_checks")

        # Phase 7: After startup
        self._diagnostics.start_phase("after_startup")
        await lifecycle.emit("after_startup")
        self._diagnostics.end_phase("after_startup")

        total_duration = (time.monotonic() - start_time) * 1000
        self._diagnostics.set_total_duration(total_duration)
        self._diagnostics.set_plugin_count(plugins.plugin_count)
        self._diagnostics.set_health_check_count(health.check_count)

        logger.info(
            "Startup complete in %.1fms (health: %s)",
            total_duration, overall_status,
        )
