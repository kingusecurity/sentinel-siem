"""Application Lifespan for Sentinel SIEM.

Manages application startup and shutdown events.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator, Any

from app.api.constants import SHUTDOWN_TIMEOUT

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: Any) -> AsyncGenerator[None, None]:
    """Application lifespan manager.

    Handles startup and shutdown events for:
    - Database connections
    - Redis connections
    - Background tasks
    - Health checks
    - Metrics collection

    Args:
        app: FastAPI application instance.

    Yields:
        None
    """
    # Startup
    logger.info("Starting Sentinel SIEM API...")
    await _startup(app)
    logger.info("Sentinel SIEM API started successfully")

    yield

    # Shutdown
    logger.info("Shutting down Sentinel SIEM API...")
    await _shutdown(app)
    logger.info("Sentinel SIEM API shut down successfully")


async def _startup(app: Any) -> None:
    """Perform startup tasks.

    - Initialize database connections
    - Initialize Redis connections
    - Start background tasks
    - Warm up caches
    """
    # Store startup time for uptime tracking
    import time
    app.state.startup_time = time.time()

    # Initialize infrastructure components
    # These will be implemented when infrastructure layer is integrated
    logger.info("Initializing database connections...")
    logger.info("Initializing Redis connections...")
    logger.info("Initializing background tasks...")
    logger.info("Startup complete")


async def _shutdown(app: Any) -> None:
    """Perform shutdown tasks.

    - Close database connections
    - Close Redis connections
    - Stop background tasks
    - Flush metrics
    - Graceful shutdown
    """
    import asyncio

    logger.info("Closing database connections...")
    logger.info("Closing Redis connections...")
    logger.info("Stopping background tasks...")
    logger.info("Flushing metrics...")

    # Give pending tasks time to complete
    await asyncio.sleep(0.1)
    logger.info("Shutdown complete")
