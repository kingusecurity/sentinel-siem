"""Database health check for Sentinel SIEM.

Health check provider for database connectivity.
"""

from __future__ import annotations

import time
from typing import Any
from dataclasses import dataclass


@dataclass
class DatabaseHealth:
    """Database health status."""

    is_healthy: bool
    latency_ms: float
    connection_pool: dict[str, Any]
    message: str = ""


class DatabaseHealthCheck:
    """Health check for database connectivity."""

    def __init__(self, engine: Any) -> None:
        """Initialize the health check.

        Args:
            engine: The database engine.
        """
        self._engine = engine

    async def check(self) -> DatabaseHealth:
        """Check database health.

        Returns:
            Database health status.
        """
        start_time = time.monotonic()

        try:
            async with self._engine.engine.connect() as conn:
                await conn.execute(
                    __import__("sqlalchemy").text("SELECT 1")
                )

            latency_ms = (time.monotonic() - start_time) * 1000
            pool_status = self._engine.pool_status

            return DatabaseHealth(
                is_healthy=True,
                latency_ms=round(latency_ms, 2),
                connection_pool=pool_status,
                message="Database connection successful",
            )

        except Exception as e:
            latency_ms = (time.monotonic() - start_time) * 1000
            return DatabaseHealth(
                is_healthy=False,
                latency_ms=round(latency_ms, 2),
                connection_pool={},
                message=f"Database connection failed: {str(e)}",
            )
