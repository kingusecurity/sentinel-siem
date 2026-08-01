"""Database base configuration for Sentinel SIEM.

Central configuration and setup for database infrastructure.
"""

from __future__ import annotations

from typing import Any
from dataclasses import dataclass


@dataclass
class DatabaseSettings:
    """Database settings from environment."""

    url: str = "postgresql+asyncpg://localhost/sentinel"
    pool_size: int = 20
    max_overflow: int = 10
    pool_timeout: int = 30
    pool_recycle: int = 1800
    echo: bool = False

    @classmethod
    def from_env(cls) -> DatabaseSettings:
        """Create settings from environment variables.

        Returns:
            Database settings from environment.
        """
        import os

        return cls(
            url=os.getenv("DATABASE_URL", cls.url),
            pool_size=int(os.getenv("DB_POOL_SIZE", str(cls.pool_size))),
            max_overflow=int(os.getenv("DB_MAX_OVERFLOW", str(cls.max_overflow))),
            pool_timeout=int(os.getenv("DB_POOL_TIMEOUT", str(cls.pool_timeout))),
            pool_recycle=int(os.getenv("DB_POOL_RECYCLE", str(cls.pool_recycle))),
            echo=os.getenv("DB_ECHO", "false").lower() == "true",
        )


class Database:
    """Main database class coordinating all database components."""

    def __init__(self, settings: DatabaseSettings | None = None) -> None:
        """Initialize the database.

        Args:
            settings: Database settings.
        """
        self._settings = settings or DatabaseSettings()
        self._engine: Any = None
        self._session_manager: Any = None
        self._initialized = False

    async def initialize(self) -> None:
        """Initialize all database components."""
        from app.infrastructure.database.engine import DatabaseEngine
        from app.infrastructure.database.session import SessionManager

        self._engine = DatabaseEngine(self._settings)
        await self._engine.initialize()

        self._session_manager = SessionManager(self._engine)
        self._session_manager.initialize()

        self._initialized = True

    async def dispose(self) -> None:
        """Dispose of all database resources."""
        if self._engine:
            await self._engine.dispose()
        self._initialized = False

    @property
    def session_manager(self) -> SessionManager:
        """Get the session manager."""
        if not self._initialized:
            raise RuntimeError("Database not initialized")
        return self._session_manager

    @property
    def engine(self) -> Any:
        """Get the database engine."""
        if not self._initialized:
            raise RuntimeError("Database not initialized")
        return self._engine
