"""Distributed Lock for Sentinel SIEM.

Redis-based distributed locking mechanism.
"""

from __future__ import annotations

import time
import uuid
from typing import Any
from dataclasses import dataclass
from contextlib import asynccontextmanager


@dataclass
class LockInfo:
    """Lock information."""

    key: str
    value: str
    acquired_at: float
    ttl_seconds: int

    @property
    def is_expired(self) -> bool:
        """Check if lock has expired."""
        return time.time() > self.acquired_at + self.ttl_seconds


class DistributedLock:
    """Redis-based distributed lock.

    Provides mutual exclusion across multiple processes.

    Example:
        lock = DistributedLock(redis_client)
        async with lock.acquire("my-resource", ttl=30):
            # Critical section
            pass
    """

    def __init__(
        self,
        redis_client: Any,
        prefix: str = "lock:",
    ) -> None:
        """Initialize the distributed lock.

        Args:
            redis_client: The Redis client.
            prefix: Key prefix for lock keys.
        """
        self._redis = redis_client
        self._prefix = prefix

    @asynccontextmanager
    async def acquire(
        self,
        key: str,
        ttl: int = 30,
        retry_times: int = 3,
        retry_delay: float = 0.1,
    ):
        """Acquire a distributed lock.

        Args:
            key: The lock key.
            ttl: Lock timeout in seconds.
            retry_times: Number of retry attempts.
            retry_delay: Delay between retries in seconds.

        Yields:
            Lock information.

        Raises:
            TimeoutError: If lock cannot be acquired.
        """
        lock_key = f"{self._prefix}{key}"
        lock_value = str(uuid.uuid4())

        for attempt in range(retry_times):
            acquired = await self._redis._redis.set(
                lock_key,
                lock_value,
                nx=True,
                ex=ttl,
            )

            if acquired:
                lock_info = LockInfo(
                    key=lock_key,
                    value=lock_value,
                    acquired_at=time.time(),
                    ttl_seconds=ttl,
                )
                try:
                    yield lock_info
                finally:
                    await self._release(lock_info)
                return

            if attempt < retry_times - 1:
                import asyncio
                await asyncio.sleep(retry_delay)

        raise TimeoutError(f"Could not acquire lock for {key}")

    async def _release(self, lock_info: LockInfo) -> None:
        """Release a distributed lock."""
        # Use Lua script for atomic release
        script = """
        if redis.call("get", KEYS[1]) == ARGV[1] then
            return redis.call("del", KEYS[1])
        else
            return 0
        end
        """
        await self._redis._redis.eval(
            script,
            1,
            lock_info.key,
            lock_info.value,
        )

    async def is_locked(self, key: str) -> bool:
        """Check if a key is locked."""
        lock_key = f"{self._prefix}{key}"
        return await self._redis.exists(lock_key)
