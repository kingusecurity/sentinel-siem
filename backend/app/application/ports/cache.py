"""Cache Ports for Sentinel SIEM.

Interfaces for caching operations.
No infrastructure dependencies.

Example:
    class CachePort(ABC):
        @abstractmethod
        async def get(self, key: str) -> Any | None: ...
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class CachePort(ABC):
    """Port for cache operations."""

    @abstractmethod
    async def get(self, key: str) -> Any | None:
        """Get a value from cache.

        Args:
            key: The cache key.

        Returns:
            The cached value or None.
        """
        ...

    @abstractmethod
    async def set(self, key: str, value: Any, ttl_seconds: int = 3600) -> None:
        """Set a value in cache.

        Args:
            key: The cache key.
            value: The value to cache.
            ttl_seconds: Time to live in seconds.
        """
        ...

    @abstractmethod
    async def delete(self, key: str) -> None:
        """Delete a value from cache.

        Args:
            key: The cache key.
        """
        ...

    @abstractmethod
    async def exists(self, key: str) -> bool:
        """Check if a key exists in cache.

        Args:
            key: The cache key.

        Returns:
            True if the key exists.
        """
        ...

    @abstractmethod
    async def clear(self, pattern: str = "*") -> None:
        """Clear cache entries matching pattern.

        Args:
            pattern: Optional pattern to match.
        """
        ...

    @abstractmethod
    async def increment(self, key: str, amount: int = 1) -> int:
        """Increment a counter.

        Args:
            key: The cache key.
            amount: The amount to increment.

        Returns:
            The new value.
        """
        ...


class DistributedCachePort(CachePort):
    """Port for distributed cache operations."""

    @abstractmethod
    async def get_many(self, keys: list[str]) -> dict[str, Any]:
        """Get multiple values from cache.

        Args:
            keys: List of cache keys.

        Returns:
            Dictionary of key-value pairs.
        """
        ...

    @abstractmethod
    async def set_many(self, mapping: dict[str, Any], ttl_seconds: int = 3600) -> None:
        """Set multiple values in cache.

        Args:
            mapping: Dictionary of key-value pairs.
            ttl_seconds: Time to live in seconds.
        """
        ...
