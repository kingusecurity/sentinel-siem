"""Audit Events for Sentinel SIEM.

Audit event definitions.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from dataclasses import dataclass, field
from typing import Any


class AuditEventType(str, Enum):
    """Audit event types."""

    # Authentication events
    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILED = "login_failed"
    LOGOUT = "logout"
    LOGOUT_ALL = "logout_all"

    # Password events
    PASSWORD_CHANGED = "password_changed"
    PASSWORD_RESET_REQUESTED = "password_reset_requested"
    PASSWORD_RESET_COMPLETED = "password_reset_completed"

    # User management events
    USER_CREATED = "user_created"
    USER_UPDATED = "user_updated"
    USER_DEACTIVATED = "user_deactivated"
    USER_REACTIVATED = "user_reactivated"

    # Role events
    ROLE_ASSIGNED = "role_assigned"
    ROLE_REMOVED = "role_removed"

    # Session events
    SESSION_CREATED = "session_created"
    SESSION_REVOKED = "session_revoked"
    SESSION_EXPIRED = "session_expired"

    # Token events
    TOKEN_REFRESHED = "token_refreshed"
    TOKEN_REFRESH_ABUSE = "token_refresh_abuse"
    TOKEN_REVOKED = "token_revoked"

    # Security events
    ACCOUNT_LOCKED = "account_locked"
    ACCOUNT_UNLOCKED = "account_unlocked"
    PERMISSION_DENIED = "permission_denied"
    SUSPICIOUS_ACTIVITY = "suspicious_activity"


@dataclass
class AuditEvent:
    """Audit event data.

    Attributes:
        event_type: Type of event.
        user_id: User who performed the action.
        target_user_id: User who was affected (if different).
        ip_address: Client IP address.
        user_agent: Client user agent.
        resource: Resource affected.
        action: Action performed.
        details: Additional event details.
        timestamp: Event timestamp.
        success: Whether action succeeded.
    """

    event_type: AuditEventType
    user_id: uuid.UUID | None = None
    target_user_id: uuid.UUID | None = None
    ip_address: str | None = None
    user_agent: str | None = None
    resource: str | None = None
    action: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    success: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Event as dictionary.
        """
        return {
            "event_type": self.event_type.value,
            "user_id": str(self.user_id) if self.user_id else None,
            "target_user_id": str(self.target_user_id) if self.target_user_id else None,
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "resource": self.resource,
            "action": self.action,
            "details": self.details,
            "timestamp": self.timestamp.isoformat(),
            "success": self.success,
        }
