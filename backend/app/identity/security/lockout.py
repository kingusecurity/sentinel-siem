"""Account Lockout Manager for Sentinel SIEM.

Manages account lockout after failed login attempts.
"""

from __future__ import annotations

import uuid
from typing import Any
from datetime import datetime, timezone, timedelta

import structlog

logger = structlog.get_logger()


class AccountLockoutManager:
    """Manages account lockout.

    Example:
        lockout = AccountLockoutManager(redis_client, config)
        if await lockout.is_locked(user_id):
            raise AccountLockedError()
    """

    def __init__(
        self,
        redis_client: Any = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        """Initialize lockout manager.

        Args:
            redis_client: Redis client instance.
            config: Lockout configuration.
        """
        self._redis = redis_client
        self._config = config or {}
        self._max_attempts = self._config.get("max_failed_attempts", 5)
        self._lockout_duration = self._config.get("lockout_duration_minutes", 30)
        self._prefix = "lockout:"
        self._attempts_prefix = "attempts:"

    async def is_locked(self, user_id: uuid.UUID) -> bool:
        """Check if user account is locked.

        Args:
            user_id: User ID.

        Returns:
            True if account is locked.
        """
        key = f"{self._prefix}{user_id}"

        if self._redis:
            lockout_until = await self._redis.get(key)
            if lockout_until:
                unlock_time = datetime.fromisoformat(lockout_until)
                if datetime.now(timezone.utc) < unlock_time:
                    return True
                else:
                    await self._redis.delete(key)
                    return False

        return False

    async def record_failed_attempt(self, user_id: uuid.UUID) -> dict[str, Any]:
        """Record a failed login attempt.

        Args:
            user_id: User ID.

        Returns:
            Attempt information including lockout status.
        """
        attempts_key = f"{self._attempts_prefix}{user_id}"
        attempts = 1

        if self._redis:
            attempts = await self._redis.incr(attempts_key)
            await self._redis.expire(attempts_key, self._lockout_duration * 60)

        should_lock = attempts >= self._max_attempts

        if should_lock:
            await self._lock_account(user_id)

        return {
            "attempts": attempts,
            "max_attempts": self._max_attempts,
            "locked": should_lock,
            "lockout_duration_minutes": self._lockout_duration if should_lock else None,
        }

    async def reset_attempts(self, user_id: uuid.UUID) -> None:
        """Reset failed attempt counter.

        Args:
            user_id: User ID.
        """
        attempts_key = f"{self._attempts_prefix}{user_id}"

        if self._redis:
            await self._redis.delete(attempts_key)

        logger.info("Login attempts reset", user_id=str(user_id))

    async def _lock_account(self, user_id: uuid.UUID) -> None:
        """Lock user account.

        Args:
            user_id: User ID.
        """
        key = f"{self._prefix}{user_id}"
        unlock_time = datetime.now(timezone.utc) + timedelta(minutes=self._lockout_duration)

        if self._redis:
            await self._redis.setex(
                key,
                self._lockout_duration * 60,
                unlock_time.isoformat(),
            )

        logger.warning(
            "Account locked",
            user_id=str(user_id),
            duration_minutes=self._lockout_duration,
        )

    async def unlock_account(self, user_id: uuid.UUID) -> None:
        """Manually unlock user account.

        Args:
            user_id: User ID.
        """
        key = f"{self._prefix}{user_id}"
        attempts_key = f"{self._attempts_prefix}{user_id}"

        if self._redis:
            await self._redis.delete(key)
            await self._redis.delete(attempts_key)

        logger.info("Account unlocked", user_id=str(user_id))

    async def get_lockout_info(self, user_id: uuid.UUID) -> dict[str, Any]:
        """Get lockout information for a user.

        Args:
            user_id: User ID.

        Returns:
            Lockout information.
        """
        key = f"{self._prefix}{user_id}"
        attempts_key = f"{self._attempts_prefix}{user_id}"

        info = {
            "is_locked": False,
            "attempts": 0,
            "max_attempts": self._max_attempts,
            "lockout_duration_minutes": self._lockout_duration,
            "unlock_time": None,
        }

        if self._redis:
            lockout_until = await self._redis.get(key)
            if lockout_until:
                unlock_time = datetime.fromisoformat(lockout_until)
                info["is_locked"] = datetime.now(timezone.utc) < unlock_time
                info["unlock_time"] = unlock_time.isoformat()

            attempts = await self._redis.get(attempts_key)
            if attempts:
                info["attempts"] = int(attempts)

        return info
