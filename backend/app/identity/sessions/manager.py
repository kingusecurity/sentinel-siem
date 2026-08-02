"""Session Manager for Sentinel SIEM.

Manages user sessions with Redis-backed storage.
"""

from __future__ import annotations

import uuid
from typing import Any
from datetime import datetime, timezone, timedelta

import structlog

logger = structlog.get_logger()


class SessionManager:
    """Manages user sessions with Redis-backed storage.

    Provides fast session lookup and management.

    Example:
        manager = SessionManager(redis_client, config)
        session_data = await manager.create_session(user_id, device_info)
    """

    def __init__(
        self,
        redis_client: Any = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        """Initialize session manager.

        Args:
            redis_client: Redis client instance.
            config: Session configuration.
        """
        self._redis = redis_client
        self._config = config or {}
        self._prefix = "session:"
        self._session_ttl = self._config.get("session_ttl_seconds", 86400)

    async def create_session(
        self,
        user_id: uuid.UUID,
        device_info: dict | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> dict[str, Any]:
        """Create a new session.

        Args:
            user_id: User ID.
            device_info: Device information.
            ip_address: Client IP.
            user_agent: Client user agent.

        Returns:
            Session data dictionary.
        """
        import secrets

        session_id = str(uuid.uuid4())
        session_token = secrets.token_urlsafe(32)

        session_data = {
            "session_id": session_id,
            "user_id": str(user_id),
            "session_token": session_token,
            "ip_address": ip_address,
            "user_agent": user_agent,
            "device_id": device_info.get("device_id") if device_info else None,
            "device_name": device_info.get("device_name") if device_info else None,
            "device_type": device_info.get("device_type", "web") if device_info else "web",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "last_activity_at": datetime.now(timezone.utc).isoformat(),
            "is_active": True,
        }

        # Store in Redis if available
        if self._redis:
            key = f"{self._prefix}{session_id}"
            await self._redis.setex(
                key,
                self._session_ttl,
                str(session_data),
            )

            # Add to user's session set
            user_key = f"{self._prefix}user:{user_id}"
            await self._redis.sadd(user_key, session_id)
            await self._redis.expire(user_key, self._session_ttl)

        logger.info(
            "Session created",
            user_id=str(user_id),
            session_id=session_id,
        )

        return session_data

    async def get_session(self, session_id: str) -> dict[str, Any] | None:
        """Get session by ID.

        Args:
            session_id: Session ID.

        Returns:
            Session data or None.
        """
        if not self._redis:
            return None

        key = f"{self._prefix}{session_id}"
        data = await self._redis.get(key)

        if data:
            import ast
            return ast.literal_eval(data)

        return None

    async def update_activity(self, session_id: str) -> bool:
        """Update session activity timestamp.

        Args:
            session_id: Session ID.

        Returns:
            True if updated.
        """
        session = await self.get_session(session_id)
        if not session:
            return False

        session["last_activity_at"] = datetime.now(timezone.utc).isoformat()

        if self._redis:
            key = f"{self._prefix}{session_id}"
            await self._redis.setex(
                key,
                self._session_ttl,
                str(session),
            )

        return True

    async def revoke_session(self, session_id: str) -> bool:
        """Revoke a session.

        Args:
            session_id: Session ID.

        Returns:
            True if revoked.
        """
        session = await self.get_session(session_id)
        if not session:
            return False

        # Remove from Redis
        if self._redis:
            key = f"{self._prefix}{session_id}"
            await self._redis.delete(key)

            # Remove from user's session set
            user_id = session.get("user_id")
            if user_id:
                user_key = f"{self._prefix}user:{user_id}"
                await self._redis.srem(user_key, session_id)

        logger.info("Session revoked", session_id=session_id)

        return True

    async def get_user_sessions(self, user_id: uuid.UUID) -> list[dict[str, Any]]:
        """Get all active sessions for a user.

        Args:
            user_id: User ID.

        Returns:
            List of session data.
        """
        if not self._redis:
            return []

        user_key = f"{self._prefix}user:{user_id}"
        session_ids = await self._redis.smembers(user_key)

        sessions = []
        for session_id in session_ids:
            session = await self.get_session(session_id.decode() if isinstance(session_id, bytes) else session_id)
            if session:
                sessions.append(session)

        return sessions
