"""Session Cleanup for Sentinel SIEM.

Periodic session cleanup task.
"""

from __future__ import annotations

import asyncio
from typing import Any

import structlog

from app.identity.sessions.repository import SessionRepository

logger = structlog.get_logger()


class SessionCleanup:
    """Periodic session cleanup.

    Removes expired sessions and tokens.

    Example:
        cleanup = SessionCleanup(session, config)
        await cleanup.start()
    """

    def __init__(
        self,
        session: Any,
        config: dict[str, Any] | None = None,
    ) -> None:
        """Initialize session cleanup.

        Args:
            session: Database session.
            config: Cleanup configuration.
        """
        self._session = session
        self._config = config or {}
        self._repository = SessionRepository(session)
        self._interval = self._config.get("cleanup_interval_seconds", 3600)
        self._running = False
        self._task: asyncio.Task | None = None

    async def start(self) -> None:
        """Start periodic cleanup."""
        if self._running:
            return

        self._running = True
        self._task = asyncio.create_task(self._cleanup_loop())
        logger.info("Session cleanup started", interval=self._interval)

    async def stop(self) -> None:
        """Stop periodic cleanup."""
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        logger.info("Session cleanup stopped")

    async def _cleanup_loop(self) -> None:
        """Main cleanup loop."""
        while self._running:
            try:
                await self.cleanup()
            except Exception as e:
                logger.error("Cleanup error", error=str(e))

            await asyncio.sleep(self._interval)

    async def cleanup(self) -> dict[str, int]:
        """Run cleanup tasks.

        Returns:
            Cleanup statistics.
        """
        stats = {
            "sessions_cleaned": 0,
            "tokens_cleaned": 0,
        }

        # Cleanup expired sessions
        stats["sessions_cleaned"] = await self._repository.cleanup_expired()

        # Cleanup expired refresh tokens
        from app.identity.models.refresh_token import RefreshToken
        from sqlalchemy import delete
        from datetime import datetime, timezone

        token_query = delete(RefreshToken).where(
            RefreshToken.expires_at < datetime.now(timezone.utc),
        )
        result = await self._session.execute(token_query)
        stats["tokens_cleaned"] = result.rowcount

        await self._session.commit()

        if any(v > 0 for v in stats.values()):
            logger.info("Session cleanup completed", **stats)

        return stats

    async def run_cleanup(self) -> dict[str, int]:
        """Run cleanup immediately.

        Returns:
            Cleanup statistics.
        """
        return await self.cleanup()
