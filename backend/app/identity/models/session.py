"""Session Model for Sentinel SIEM.

User session domain model.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    String,
    Boolean,
    DateTime,
    ForeignKey,
    Text,
    Integer,
    Index,
)
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import relationship

from app.infrastructure.database.base import Base, TimestampMixin


class UserSession(Base, TimestampMixin):
    """User session domain model.

    Represents an active user session.

    Attributes:
        id: Unique session identifier.
        user_id: Associated user.
        session_token: Hashed session token.
        refresh_token_id: Associated refresh token.
        ip_address: Client IP address.
        user_agent: Client user agent string.
        device_id: Device identifier.
        device_name: Human-readable device name.
        device_type: Device type (web, mobile, api).
        is_active: Whether session is active.
        last_activity_at: Last activity timestamp.
        expires_at: Session expiration.
        refresh_count: Number of token refreshes.
        max_refreshes: Maximum allowed refreshes.
        revoked_at: When session was revoked.
        revoked_reason: Reason for revocation.
    """

    __tablename__ = "identity_sessions"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("identity_users.id"), nullable=False)
    session_token = Column(String(255), unique=True, nullable=False, index=True)
    refresh_token_id = Column(UUID(as_uuid=True), ForeignKey("identity_refresh_tokens.id"), nullable=True)
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(Text, nullable=True)
    device_id = Column(String(255), nullable=True)
    device_name = Column(String(255), nullable=True)
    device_type = Column(String(50), nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    last_activity_at = Column(DateTime(timezone=True), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    refresh_count = Column(Integer, default=0, nullable=False)
    max_refreshes = Column(Integer, default=100, nullable=False)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revoked_reason = Column(String(100), nullable=True)
    metadata_ = Column("metadata", JSONB, nullable=True)

    # Relationships
    user = relationship("User", back_populates="sessions")
    refresh_token = relationship("RefreshToken", back_populates="session", foreign_keys=[refresh_token_id])

    __table_args__ = (
        Index("ix_identity_sessions_user", "user_id"),
        Index("ix_identity_sessions_active", "is_active"),
        Index("ix_identity_sessions_expires", "expires_at"),
    )

    @property
    def is_expired(self) -> bool:
        """Check if session has expired."""
        return datetime.now(timezone.utc) > self.expires_at

    @property
    def is_valid(self) -> bool:
        """Check if session is valid (active and not expired)."""
        return self.is_active and not self.is_expired and self.revoked_at is None

    @property
    def can_refresh(self) -> bool:
        """Check if session can be refreshed."""
        return self.is_valid and self.refresh_count < self.max_refreshes

    def revoke(self, reason: str = "user_logout") -> None:
        """Revoke the session.

        Args:
            reason: Reason for revocation.
        """
        self.is_active = False
        self.revoked_at = datetime.now(timezone.utc)
        self.revoked_reason = reason

    def record_activity(self) -> None:
        """Record session activity."""
        self.last_activity_at = datetime.now(timezone.utc)

    def increment_refresh(self) -> None:
        """Increment refresh counter."""
        self.refresh_count += 1

    @classmethod
    def create(
        cls,
        user_id: uuid.UUID,
        session_token: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
        device_info: dict | None = None,
        expires_at: datetime | None = None,
    ) -> UserSession:
        """Create a new session.

        Args:
            user_id: User ID.
            session_token: Session token.
            ip_address: Client IP.
            user_agent: Client user agent.
            device_info: Device information dict.
            expires_at: Expiration timestamp.

        Returns:
            New session instance.
        """
        from datetime import timedelta

        if expires_at is None:
            expires_at = datetime.now(timezone.utc) + timedelta(hours=24)

        return cls(
            user_id=user_id,
            session_token=session_token,
            ip_address=ip_address,
            user_agent=user_agent,
            device_id=device_info.get("device_id") if device_info else None,
            device_name=device_info.get("device_name") if device_info else None,
            device_type=device_info.get("device_type", "web") if device_info else "web",
            expires_at=expires_at,
            last_activity_at=datetime.now(timezone.utc),
        )
