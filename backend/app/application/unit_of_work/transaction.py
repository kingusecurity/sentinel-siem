"""Transaction interfaces for Sentinel SIEM.

Interfaces for transaction management.
No infrastructure dependencies.

Example:
    class TransactionPort(ABC):
        @abstractmethod
        async def begin(self) -> None: ...
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from enum import Enum
from typing import Any
from dataclasses import dataclass


class TransactionIsolationLevel(Enum):
    """Transaction isolation levels."""

    READ_COMMITTED = "read_committed"
    REPEATABLE_READ = "repeatable_read"
    SERIALIZABLE = "serializable"


@dataclass(frozen=True)
class TransactionOptions:
    """Transaction configuration options."""

    isolation_level: TransactionIsolationLevel = TransactionIsolationLevel.READ_COMMITTED
    read_only: bool = False
    timeout_seconds: float = 30.0


class TransactionPort(ABC):
    """Port for transaction operations."""

    @abstractmethod
    async def begin(self, options: TransactionOptions | None = None) -> None:
        """Begin a new transaction.

        Args:
            options: Optional transaction options.
        """
        ...

    @abstractmethod
    async def commit(self) -> None:
        """Commit the current transaction."""
        ...

    @abstractmethod
    async def rollback(self) -> None:
        """Rollback the current transaction."""
        ...

    @abstractmethod
    async def savepoint(self) -> str:
        """Create a savepoint.

        Returns:
            The savepoint identifier.
        """
        ...

    @abstractmethod
    async def rollback_to_savepoint(self, savepoint_id: str) -> None:
        """Rollback to a savepoint.

        Args:
            savepoint_id: The savepoint identifier.
        """
        ...

    @abstractmethod
    async def release_savepoint(self, savepoint_id: str) -> None:
        """Release a savepoint.

        Args:
            savepoint_id: The savepoint identifier.
        """
        ...

    @property
    @abstractmethod
    def is_active(self) -> bool:
        """Check if transaction is active."""
        ...

    @property
    @abstractmethod
    def is_read_only(self) -> bool:
        """Check if transaction is read-only."""
        ...


class TransactionManagerPort(ABC):
    """Port for managing multiple transactions."""

    @abstractmethod
    async def get_transaction(self) -> TransactionPort:
        """Get a new transaction.

        Returns:
            A new transaction instance.
        """
        ...

    @abstractmethod
    async def dispose(self) -> None:
        """Dispose of all transactions."""
        ...
