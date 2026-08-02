"""Throttling Manager for Sentinel SIEM.

Rate limiting for login attempts.
"""

from __future__ import annotations

import uuid
from typing import Any
from datetime import datetime, timezone, timedelta

import structlog

logger = structlog.get_logger()


class ThrottlingManager:
    """Manages rate limiting for authentication.

    Example:
        throttling = ThrottlingManager(redis_client, config)
        if await throttling.is_throttled(email, ip):
            raise ThrottledError()
    """

    def __init__(
        self,
        redis_client: Any = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        """Initialize throttling manager.

        Args:
            redis_client: Redis client instance.
            config: Throttling configuration.
        """
        self._redis = redis_client
        self._config = config or {}
        self._max_attempts = self._config.get("max_attempts", 10)
        self._window_seconds = self._config.get("window_seconds", 300)
        self._prefix = "throttle:"

    async def is_throttled(
        self,
        email: str | None = None,
        ip_address: str | None = None,
    ) -> bool:
        """Check if request is throttled.

        Args:
            email: User email.
            ip_address: Client IP.

        Returns:
            True if throttled.
        """
        if self._redis is None:
            return False

        # Check email-based throttling
        if email:
            if await self._is_key_throttled(f"email:{email.lower()}"):
                return True

        # Check IP-based throttling
        if ip_address:
            if await self._is_key_throttled(f"ip:{ip_address}"):
                return True

        return False

    async def record_attempt(
        self,
        email: str | None = None,
        ip_address: str | None = None,
    ) -> dict[str, Any]:
        """Record a login attempt.

        Args:
            email: User email.
            ip_address: Client IP.

        Returns:
            Throttling information.
        """
        if self._redis is None:
            return {"throttled": False}

        attempts = 0

        if email:
            attempts = await self._record_key_attempt(f"email:{email.lower()}")

        if ip_address:
            ip_attempts = await self._record_key_attempt(f"ip:{ip_address}")
            attempts = max(attempts, ip_attempts)

        return {
            "throttled": attempts >= self._max_attempts,
            "attempts": attempts,
            "max_attempts": self._max_attempts,
            "window_seconds": self._window_seconds,
        }

    async def reset(
        self,
        email: str | None = None,
        ip_address: str | None = None,
    ) -> None:
        """Reset throttling counters.

        Args:
            email: User email.
            ip_address: Client IP.
        """
        if self._redis is None:
            return

        if email:
            key = f"{self._prefix}email:{email.lower()}"
            await self._redis.delete(key)

        if ip_address:
            key = f"{self._prefix}ip:{ip_address}"
            await self._redis.delete(key)

    async def _is_key_throttled(self, key_suffix: str) -> bool:
        """Check if key is throttled.

        Args:
            key_suffix: Key suffix.

        Returns:
            True if throttled.
        """
        key = f"{self._prefix}{key_suffix}"
        count = await self._redis.get(key)

        if count and int(count) >= self._max_attempts:
            return True

        return False

    async def _record_key_attempt(self, key_suffix: str) -> int:
        """Record attempt for a key.

        Args:
            key_suffix: Key suffix.

        Returns:
            Current attempt count.
        """
        key = f"{self._prefix}{key_suffix}"

        count = await self._redis.incr(key)
        if count == 1:
            await self._redis.expire(key, self._window_seconds)

        return count

    async def get_throttle_info(
        self,
        email: str | None = None,
        ip_address: str | None = None,
    ) -> dict[str, Any]:
        """Get throttling information.

        Args:
            email: User email.
            ip_address: Client IP.

        Returns:
            Throttling information.
        """
        info = {
            "is_throttled": False,
            "email_attempts": 0,
            "ip_attempts": 0,
            "max_attempts": self._max_attempts,
            "window_seconds": self._window_seconds,
        }

        if self._redis is None:
            return info

        if email:
            key = f"{self._prefix}email:{email.lower()}"
            count = await self._redis.get(key)
            if count:
                info["email_attempts"] = int(count)

        if ip_address:
            key = f"{self._prefix}ip:{ip_address}"
            count = await self._redis.get(key)
            if count:
                info["ip_attempts"] = int(count)

        info["is_throttled"] = (
            info["email_attempts"] >= self._max_attempts or
            info["ip_attempts"] >= self._max_attempts
        )

        return info
