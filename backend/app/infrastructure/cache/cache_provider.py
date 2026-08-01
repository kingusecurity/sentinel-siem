"""Cache Provider for Sentinel SIEM.

Implements the cache port using Redis.
"""

from __future__ import annotations

from typing import Any

from app.application.ports.cache import CachePort, DistributedCachePort
from app.infrastructure.cache.redis_client import RedisClient


class RedisCacheProvider(CachePort):
    """Redis implementation of cache port."""

    def __init__(
        self,
        redis_client: RedisClient,
        prefix: str = "sentinel:",
        default_ttl: int = 3600,
    ) -> None:
        """Initialize the cache provider.

        Args:
            redis_client: The Redis client.
            prefix: Key prefix for namespacing.
            default_ttl: Default TTL in seconds.
        """
        self._redis = redis_client
        self._prefix = prefix
        self._default_ttl = default_ttl

    def _make_key(self, key: str) -> str:
        """Create a prefixed key."""
        return f"{self._prefix}{key}"

    async def get(self, key: str) -> Any | None:
        """Get a value from cache."""
        return await self._redis.get(self._make_key(key))

    async def set(
        self,
        key: str,
        value: Any,
        ttl_seconds: int = 3600,
    ) -> None:
        """Set a value in cache."""
        await self._redis.set(self._make_key(key), value, ttl_seconds)

    async def delete(self, key: str) -> None:
        """Delete a value from cache."""
        await self._redis.delete(self._make_key(key))

    async def exists(self, key: str) -> bool:
        """Check if a key exists in cache."""
        return await self._redis.exists(self._make_key(key))

    async def clear(self, pattern: str = "*") -> None:
        """Clear cache entries matching pattern."""
        await self._redis.clear(f"{self._prefix}{pattern}")

    async def increment(self, key: str, amount: int = 1) -> int:
        """Increment a counter."""
        return await self._redis.increment(self._make_key(key), amount)


class RedisDistributedCacheProvider(RedisCacheProvider, DistributedCachePort):
    """Redis implementation of distributed cache port."""

    async def get_many(self, keys: list[str]) -> dict[str, Any]:
        """Get multiple values from cache."""
        result = {}
        for key in keys:
            value = await self.get(key)
            if value is not None:
                result[key] = value
        return result

    async def set_many(
        self,
        mapping: dict[str, Any],
        ttl_seconds: int = 3600,
    ) -> None:
        """Set multiple values in cache."""
        for key, value in mapping.items():
            await self.set(key, value, ttl_seconds)
