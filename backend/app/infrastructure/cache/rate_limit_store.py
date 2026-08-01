"""Rate Limit Store for Sentinel SIEM.

Redis-based rate limiting using sliding window algorithm.
"""

from __future__ import annotations

import time
from typing import Any
from dataclasses import dataclass


@dataclass
class RateLimitResult:
    """Rate limit check result."""

    allowed: bool
    limit: int
    remaining: int
    reset_at: float
    retry_after: float | None = None


class RateLimitStore:
    """Redis-based rate limit store.

    Implements sliding window rate limiting.

    Example:
        store = RateLimitStore(redis_client)
        result = await store.check(
            key="api:192.168.1.1",
            limit=100,
            window_seconds=60,
        )
        if not result.allowed:
            print(f"Rate limited, retry after {result.retry_after}s")
    """

    def __init__(
        self,
        redis_client: Any,
        prefix: str = "ratelimit:",
    ) -> None:
        """Initialize the rate limit store.

        Args:
            redis_client: The Redis client.
            prefix: Key prefix for rate limit keys.
        """
        self._redis = redis_client
        self._prefix = prefix

    async def check(
        self,
        key: str,
        limit: int,
        window_seconds: int = 60,
    ) -> RateLimitResult:
        """Check rate limit.

        Args:
            key: The rate limit key.
            limit: Maximum requests allowed.
            window_seconds: Time window in seconds.

        Returns:
            Rate limit check result.
        """
        full_key = f"{self._prefix}{key}"
        now = time.time()
        window_start = now - window_seconds

        # Use Redis sorted set for sliding window
        pipe = self._redis._redis.pipeline()

        # Remove old entries
        pipe.zremrangebyscore(full_key, 0, window_start)

        # Count current window requests
        pipe.zcard(full_key)

        # Add current request
        pipe.zadd(full_key, {str(now): now})

        # Set expiry
        pipe.expire(full_key, window_seconds)

        results = await pipe.execute()
        current_count = results[1]

        allowed = current_count < limit
        remaining = max(0, limit - current_count - 1)
        reset_at = now + window_seconds

        retry_after = None
        if not allowed:
            # Calculate retry after based on oldest entry in window
            oldest = await self._redis._redis.zrange(full_key, 0, 0, withscores=True)
            if oldest:
                retry_after = window_seconds - (now - oldest[0][1])

        return RateLimitResult(
            allowed=allowed,
            limit=limit,
            remaining=remaining,
            reset_at=reset_at,
            retry_after=retry_after,
        )

    async def reset(self, key: str) -> None:
        """Reset rate limit for a key.

        Args:
            key: The rate limit key.
        """
        full_key = f"{self._prefix}{key}"
        await self._redis.delete(full_key)

    async def get_usage(
        self,
        key: str,
        window_seconds: int = 60,
    ) -> int:
        """Get current usage count.

        Args:
            key: The rate limit key.
            window_seconds: Time window in seconds.

        Returns:
            Current request count.
        """
        full_key = f"{self._prefix}{key}"
        now = time.time()
        window_start = now - window_seconds

        # Remove old entries and count
        await self._redis._redis.zremrangebyscore(full_key, 0, window_start)
        return await self._redis._redis.zcard(full_key)
