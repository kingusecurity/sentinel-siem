"""Refresh Token Model for Sentinel SIEM.

Refresh token domain model.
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
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from app.infrastructure.database.base import Base, TimestampMixin


class RefreshToken(Base, TimestampMixin):
    """Refresh token domain model.

    Represents a refresh token for token rotation.

    Attributes:
        id: Unique token identifier.
        user_id: Associated user.
        token_hash: Hashed refresh token.
        session_id: Associated session.
        family: Token family for rotation tracking.
        expires_at: Token expiration.
        revoked_at: When token was revoked.
        revoked_reason: Reason for revocation.
        replaced_by: Token that replaced this one.
        ip_address: IP address when token was created.
        user_agent: User agent when token was created.
        usage_count: Number of times token has been used.
    """

    __tablename__ = "identity_refresh_tokens"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("identity_users.id"), nullable=False)
    token_hash = Column(String(255), unique=True, nullable=False, index=True)
    session_id = Column(UUID(as_uuid=True), ForeignKey("identity_sessions.id"), nullable=True)
    family = Column(String(100), nullable=False, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revoked_reason = Column(String(100), nullable=True)
    replaced_by = Column(UUID(as_uuid=True), nullable=True)
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(Text, nullable=True)
    usage_count = Column(Integer, default=0, nullable=False)

    # Relationships
    user = relationship("User", back_populates="refresh_tokens")
    session = relationship("UserSession", back_populates="refresh_token", foreign_keys=[session_id])

    __table_args__ = (
        Index("ix_refresh_tokens_user", "user_id"),
        Index("ix_refresh_tokens_family", "family"),
        Index("ix_refresh_tokens_expires", "expires_at"),
    )

    @property
    def is_expired(self) -> bool:
        """Check if token has expired."""
        return datetime.now(timezone.utc) > self.expires_at

    @property
    def is_revoked(self) -> bool:
        """Check if token has been revoked."""
        return self.revoked_at is not None

    @property
    def is_valid(self) -> bool:
        """Check if token is valid."""
        return not self.is_expired and not self.is_revoked

    def revoke(self, reason: str = "token_rotation", replaced_by: uuid.UUID | None = None) -> None:
        """Revoke the token.

        Args:
            reason: Reason for revocation.
            replaced_by: Token that replaces this one.
        """
        self.revoked_at = datetime.now(timezone.utc)
        self.revoked_reason = reason
        self.replaced_by = replaced_by

    def increment_usage(self) -> None:
        """Increment usage counter."""
        self.usage_count += 1

    @classmethod
    def create(
        cls,
        user_id: uuid.UUID,
        token_hash: str,
        family: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
        session_id: uuid.UUID | None = None,
        expires_at: datetime | None = None,
    ) -> RefreshToken:
        """Create a new refresh token.

        Args:
            user_id: User ID.
            token_hash: Hashed token value.
            family: Token family.
            ip_address: Client IP.
            user_agent: Client user agent.
            session_id: Session ID.
            expires_at: Expiration timestamp.

        Returns:
            New refresh token instance.
        """
        from datetime import timedelta

        if expires_at is None:
            expires_at = datetime.now(timezone.utc) + timedelta(days=30)

        return cls(
            user_id=user_id,
            token_hash=token_hash,
            family=family,
            ip_address=ip_address,
            user_agent=user_agent,
            session_id=session_id,
            expires_at=expires_at,
        )
