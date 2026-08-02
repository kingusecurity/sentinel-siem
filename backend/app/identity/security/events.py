"""Security Events for Sentinel SIEM.

Tracks security-related events for monitoring.
"""

from __future__ import annotations

import uuid
from typing import Any
from datetime import datetime, timezone
from enum import Enum
from dataclasses import dataclass, field

import structlog

logger = structlog.get_logger()


class SecurityEventType(str, Enum):
    """Security event types."""

    BRUTE_FORCE_ATTEMPT = "brute_force_attempt"
    CREDENTIAL_STUFFING = "credential_stuffing"
    SUSPICIOUS_LOGIN = "suspicious_login"
    TOKEN_THEFT = "token_theft"
    SESSION_HIJACK = "session_hijack"
    PERMISSION_DENIED = "permission_denied"
    ACCOUNT_LOCKOUT = "account_lockout"
    UNUSUAL_LOCATION = "unusual_location"
    UNUSUAL_DEVICE = "unusual_device"
    PASSWORD_SPRAY = "password_spray"


@dataclass
class SecurityEvent:
    """Security event data."""

    event_type: SecurityEventType
    user_id: uuid.UUID | None = None
    email: str | None = None
    ip_address: str | None = None
    user_agent: str | None = None
    device_id: str | None = None
    risk_score: int = 0
    details: dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class SecurityEventTracker:
    """Tracks security events for monitoring.

    Example:
        tracker = SecurityEventTracker(redis_client, config)
        await tracker.record_event(SecurityEvent(
            event_type=SecurityEventType.BRUTE_FORCE_ATTEMPT,
            ip_address="192.168.1.100",
            risk_score=75,
        ))
    """

    def __init__(
        self,
        redis_client: Any = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        """Initialize security event tracker.

        Args:
            redis_client: Redis client instance.
            config: Configuration.
        """
        self._redis = redis_client
        self._config = config or {}
        self._prefix = "security:"
        self._event_ttl = self._config.get("event_ttl_seconds", 2592000)  # 30 days

    async def record_event(self, event: SecurityEvent) -> None:
        """Record a security event.

        Args:
            event: Security event to record.
        """
        event_key = f"{self._prefix}event:{event.event_type.value}"
        timestamp = event.timestamp.isoformat()

        # Store event
        if self._redis:
            # Add to event list
            await self._redis.lpush(event_key, str(event.__dict__))

            # Trim old events
            await self._redis.ltrim(event_key, 0, 999)

            # Add to IP-based tracking
            if event.ip_address:
                ip_key = f"{self._prefix}ip:{event.ip_address}"
                await self._redis.lpush(ip_key, timestamp)
                await self._redis.expire(ip_key, self._event_ttl)

            # Add to user-based tracking
            if event.user_id:
                user_key = f"{self._prefix}user:{event.user_id}"
                await self._redis.lpush(user_key, str(event.__dict__))

        # Log high-risk events
        if event.risk_score >= 70:
            logger.warning(
                "High-risk security event",
                event_type=event.event_type.value,
                user_id=str(event.user_id) if event.user_id else None,
                ip_address=event.ip_address,
                risk_score=event.risk_score,
            )

    async def get_events_by_type(
        self,
        event_type: SecurityEventType,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Get events by type.

        Args:
            event_type: Event type.
            limit: Maximum events to return.

        Returns:
            List of events.
        """
        if self._redis is None:
            return []

        key = f"{self._prefix}event:{event_type.value}"
        events = await self._redis.lrange(key, 0, limit - 1)

        return [eval(e) if isinstance(e, str) else e for e in events]

    async def get_events_by_ip(
        self,
        ip_address: str,
        limit: int = 100,
    ) -> list[str]:
        """Get events by IP address.

        Args:
            ip_address: IP address.
            limit: Maximum events to return.

        Returns:
            List of event timestamps.
        """
        if self._redis is None:
            return []

        key = f"{self._prefix}ip:{ip_address}"
        return await self._redis.lrange(key, 0, limit - 1)

    async def get_events_by_user(
        self,
        user_id: uuid.UUID,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Get events by user.

        Args:
            user_id: User ID.
            limit: Maximum events to return.

        Returns:
            List of events.
        """
        if self._redis is None:
            return []

        key = f"{self._prefix}user:{user_id}"
        events = await self._redis.lrange(key, 0, limit - 1)

        return [eval(e) if isinstance(e, str) else e for e in events]

    async def calculate_risk_score(
        self,
        ip_address: str | None = None,
        email: str | None = None,
    ) -> int:
        """Calculate risk score based on recent events.

        Args:
            ip_address: IP address.
            email: Email address.

        Returns:
            Risk score (0-100).
        """
        score = 0

        if ip_address:
            ip_events = await self.get_events_by_ip(ip_address, limit=10)
            score += min(len(ip_events) * 10, 50)

        if email:
            # Check for multiple accounts with failed logins
            # This is simplified - real implementation would check more
            pass

        return min(score, 100)

    async def is_suspicious_ip(self, ip_address: str) -> bool:
        """Check if IP has suspicious activity.

        Args:
            ip_address: IP address.

        Returns:
            True if suspicious.
        """
        events = await self.get_events_by_ip(ip_address, limit=10)
        return len(events) >= 5
