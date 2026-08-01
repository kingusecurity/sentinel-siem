"""Redis Client for Sentinel SIEM.

Async Redis client wrapper with connection management.
"""

from __future__ import annotations

import json
from typing import Any
from dataclasses import dataclass


@dataclass
class RedisConfig:
    """Redis configuration."""

    url: str = "redis://localhost:6379"
    encoding: str = "utf-8"
    decode_responses: bool = True
    max_connections: int = 20
    socket_timeout: float = 5.0
    socket_connect_timeout: float = 5.0
    retry_on_timeout: bool = True
    health_check_interval: int = 30


class RedisClient:
    """Async Redis client wrapper.

    Provides connection management and basic operations.

    Example:
        client = RedisClient(config)
        await client.initialize()
        await client.set("key", "value", ttl=3600)
        value = await client.get("key")
    """

    def __init__(self, config: RedisConfig) -> None:
        """Initialize the Redis client.

        Args:
            config: Redis configuration.
        """
        self._config = config
        self._redis: Any = None

    async def initialize(self) -> None:
        """Initialize the Redis connection."""
        try:
            import redis.asyncio as aioredis

            self._redis = aioredis.from_url(
                self._config.url,
                encoding=self._config.encoding,
                decode_responses=self._config.decode_responses,
                max_connections=self._config.max_connections,
                socket_timeout=self._config.socket_timeout,
                socket_connect_timeout=self._config.socket_connect_timeout,
                retry_on_timeout=self._config.retry_on_timeout,
                health_check_interval=self._config.health_check_interval,
            )
        except ImportError:
            raise RuntimeError("redis package not installed")

    async def close(self) -> None:
        """Close the Redis connection."""
        if self._redis:
            await self._redis.close()

    async def get(self, key: str) -> Any | None:
        """Get a value by key.

        Args:
            key: The cache key.

        Returns:
            The cached value or None.
        """
        if self._redis is None:
            raise RuntimeError("Redis not initialized")

        value = await self._redis.get(key)
        if value is None:
            return None

        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return value

    async def set(
        self,
        key: str,
        value: Any,
        ttl: int | None = None,
    ) -> None:
        """Set a key-value pair.

        Args:
            key: The cache key.
            value: The value to cache.
            ttl: Time to live in seconds.
        """
        if self._redis is None:
            raise RuntimeError("Redis not initialized")

        serialized = json.dumps(value, default=str)

        if ttl:
            await self._redis.setex(key, ttl, serialized)
        else:
            await self._redis.set(key, serialized)

    async def delete(self, key: str) -> None:
        """Delete a key.

        Args:
            key: The cache key.
        """
        if self._redis is None:
            raise RuntimeError("Redis not initialized")

        await self._redis.delete(key)

    async def exists(self, key: str) -> bool:
        """Check if a key exists.

        Args:
            key: The cache key.

        Returns:
            True if the key exists.
        """
        if self._redis is None:
            raise RuntimeError("Redis not initialized")

        return bool(await self._redis.exists(key))

    async def increment(self, key: str, amount: int = 1) -> int:
        """Increment a counter.

        Args:
            key: The cache key.
            amount: The amount to increment.

        Returns:
            The new value.
        """
        if self._redis is None:
            raise RuntimeError("Redis not initialized")

        return await self._redis.incrby(key, amount)

    async def clear(self, pattern: str = "*") -> None:
        """Clear keys matching pattern.

        Args:
            pattern: The key pattern.
        """
        if self._redis is None:
            raise RuntimeError("Redis not initialized")

        cursor = 0
        while True:
            cursor, keys = await self._redis.scan(cursor, match=pattern, count=100)
            if keys:
                await self._redis.delete(*keys)
            if cursor == 0:
                break

    @property
    def is_connected(self) -> bool:
        """Check if Redis is connected."""
        return self._redis is not None
