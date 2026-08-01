"""Database engine for Sentinel SIEM.

Async SQLAlchemy engine configuration with connection pooling.
"""

from __future__ import annotations

from typing import Any
from dataclasses import dataclass


@dataclass
class DatabaseConfig:
    """Database configuration."""

    url: str = "postgresql+asyncpg://localhost/sentinel"
    pool_size: int = 20
    max_overflow: int = 10
    pool_timeout: int = 30
    pool_recycle: int = 1800
    pool_pre_ping: bool = True
    echo: bool = False
    echo_pool: bool = False


class DatabaseEngine:
    """Async SQLAlchemy engine manager.

    Manages the database engine lifecycle and connection pooling.

    Example:
        engine = DatabaseEngine(config)
        await engine.initialize()
        async with engine.session() as session:
            result = await session.execute(query)
    """

    def __init__(self, config: DatabaseConfig) -> None:
        """Initialize the engine manager.

        Args:
            config: Database configuration.
        """
        self._config = config
        self._engine: Any = None
        self._session_factory: Any = None

    async def initialize(self) -> None:
        """Initialize the database engine."""
        from sqlalchemy.ext.asyncio import (
            AsyncSession,
            async_sessionmaker,
            create_async_engine,
        )

        self._engine = create_async_engine(
            self._config.url,
            pool_size=self._config.pool_size,
            max_overflow=self._config.max_overflow,
            pool_timeout=self._config.pool_timeout,
            pool_recycle=self._config.pool_recycle,
            pool_pre_ping=self._config.pool_pre_ping,
            echo=self._config.echo,
            echo_pool=self._config.echo_pool,
        )

        self._session_factory = async_sessionmaker(
            bind=self._engine,
            class_=AsyncSession,
            expire_on_commit=False,
        )

    async def dispose(self) -> None:
        """Dispose of the database engine."""
        if self._engine:
            await self._engine.dispose()

    def create_session(self) -> Any:
        """Create a new database session.

        Returns:
            A new async session.
        """
        if self._session_factory is None:
            raise RuntimeError("Engine not initialized")
        return self._session_factory()

    @property
    def engine(self) -> Any:
        """Get the underlying engine."""
        return self._engine

    @property
    def pool_status(self) -> dict[str, Any]:
        """Get connection pool status."""
        if self._engine is None:
            return {"status": "not_initialized"}

        pool = self._engine.pool
        return {
            "size": pool.size(),
            "checked_in": pool.checkedin(),
            "checked_out": pool.checkedout(),
            "overflow": pool.overflow(),
            "status": "healthy",
        }
