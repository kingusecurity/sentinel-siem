"""Database session management for Sentinel SIEM.

Async session factory and context manager.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

from sqlalchemy.ext.asyncio import AsyncSession


class SessionManager:
    """Manages database sessions.

    Provides async context manager for session management.

    Example:
        async with session_manager.session() as session:
            result = await session.execute(query)
    """

    def __init__(self, engine: Any) -> None:
        """Initialize the session manager.

        Args:
            engine: The database engine.
        """
        self._engine = engine
        self._session_factory: Any = None

    def initialize(self) -> None:
        """Initialize the session factory."""
        from sqlalchemy.ext.asyncio import async_sessionmaker

        self._session_factory = async_sessionmaker(
            bind=self._engine.engine,
            class_=AsyncSession,
            expire_on_commit=False,
        )

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        """Create a database session.

        Yields:
            An async database session.
        """
        if self._session_factory is None:
            raise RuntimeError("Session manager not initialized")

        session = self._session_factory()
        try:
            yield session
        finally:
            await session.close()

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[AsyncSession]:
        """Create a database session with automatic commit/rollback.

        Yields:
            An async database session within a transaction.
        """
        if self._session_factory is None:
            raise RuntimeError("Session manager not initialized")

        session = self._session_factory()
        try:
            async with session.begin():
                yield session
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()
