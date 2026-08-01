"""Graceful shutdown for Sentinel SIEM.

Provides infrastructure for orderly application shutdown:
resource cleanup, connection draining, and timeout handling.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from app.core.bootstrap.constants import ApplicationState
from app.core.bootstrap.diagnostics import DiagnosticsManager

logger = logging.getLogger("sentinel.bootstrap.shutdown")


class ShutdownManager:
    """Manages the application shutdown sequence.

    Ensures orderly shutdown with timeout protection
    and error isolation.

    Example:
        shutdown = ShutdownManager(diagnostics)
        await shutdown.run(container, plugins, lifecycle)
    """

    DEFAULT_TIMEOUT_SECONDS = 30.0

    def __init__(
        self,
        diagnostics: DiagnosticsManager,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self._diagnostics = diagnostics
        self._timeout = timeout

    async def run(
        self,
        container: Any,
        plugins: Any,
        lifecycle: Any,
    ) -> None:
        """Run the complete shutdown sequence.

        Args:
            container: The service container.
            plugins: The plugin manager.
            lifecycle: The lifecycle manager.
        """
        start_time = time.monotonic()

        try:
            # Phase 1: Before shutdown
            self._diagnostics.start_phase("before_shutdown")
            await lifecycle.emit("before_shutdown")
            self._diagnostics.end_phase("before_shutdown")

            # Phase 2: Shutdown plugins (reverse order)
            self._diagnostics.start_phase("shutdown_plugins")
            await self._shutdown_with_timeout(plugins.shutdown_all)
            self._diagnostics.end_phase("shutdown_plugins")

            # Phase 3: Dispose container
            self._diagnostics.start_phase("dispose_container")
            container.dispose()
            self._diagnostics.end_phase("dispose_container")

            # Phase 4: After shutdown
            self._diagnostics.start_phase("after_shutdown")
            await lifecycle.emit("after_shutdown")
            self._diagnostics.end_phase("after_shutdown")

            total_duration = (time.monotonic() - start_time) * 1000
            logger.info("Shutdown complete in %.1fms", total_duration)

        except asyncio.TimeoutError:
            logger.error("Shutdown timed out after %.1fs", self._timeout)
        except Exception as e:
            logger.error("Shutdown failed: %s", e)
            raise

    async def _shutdown_with_timeout(self, func: Any) -> None:
        """Run a shutdown function with timeout protection."""
        try:
            await asyncio.wait_for(
                asyncio.create_task(func()),
                timeout=self._timeout,
            )
        except asyncio.TimeoutError:
            logger.warning(
                "Shutdown operation timed out after %.1fs",
                self._timeout,
            )
            raise
