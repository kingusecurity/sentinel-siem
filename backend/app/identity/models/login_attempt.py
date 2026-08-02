"""Login Attempt Model for Sentinel SIEM.

Login attempt tracking domain model.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum

from sqlalchemy import (
    Column,
    String,
    Boolean,
    DateTime,
    ForeignKey,
    Text,
    Index,
)
from sqlalchemy.dialects.postgresql import UUID, JSONB

from app.infrastructure.database.base import Base, TimestampMixin


class LoginAttemptStatus(str, Enum):
    """Login attempt status."""

    SUCCESS = "success"
    FAILED = "failed"
    LOCKED = "locked"
    THROTTLED = "throttled"
    SUSPICIOUS = "suspicious"


class LoginAttempt(Base, TimestampMixin):
    """Login attempt domain model.

    Tracks all login attempts for security monitoring.

    Attributes:
        id: Unique attempt identifier.
        user_id: User ID (if known).
        email: Email used in attempt.
        ip_address: Client IP address.
        user_agent: Client user agent.
        device_id: Device identifier.
        status: Attempt status.
        failure_reason: Reason for failure.
        is_suspicious: Whether attempt is suspicious.
        risk_score: Risk score (0-100).
        country: Detected country.
        city: Detected city.
        latitude: Geolocation latitude.
        longitude: Geolocation longitude.
        metadata_: Additional metadata.
    """

    __tablename__ = "identity_login_attempts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("identity_users.id"), nullable=True)
    email = Column(String(255), nullable=False, index=True)
    ip_address = Column(String(45), nullable=False, index=True)
    user_agent = Column(Text, nullable=True)
    device_id = Column(String(255), nullable=True)
    status = Column(String(20), nullable=False)
    failure_reason = Column(String(100), nullable=True)
    is_suspicious = Column(Boolean, default=False, nullable=False)
    risk_score = Column(Integer, default=0, nullable=False)
    country = Column(String(100), nullable=True)
    city = Column(String(100), nullable=True)
    latitude = Column(String(50), nullable=True)
    longitude = Column(String(50), nullable=True)
    metadata_ = Column("metadata", JSONB, nullable=True)

    # Relationships
    user = relationship("User", back_populates="login_attempts")

    __table_args__ = (
        Index("ix_login_attempts_user", "user_id"),
        Index("ix_login_attempts_timestamp", "created_at"),
        Index("ix_login_attempts_status", "status"),
    )

    @property
    def is_success(self) -> bool:
        """Check if attempt was successful."""
        return self.status == LoginAttemptStatus.SUCCESS

    @property
    def is_failure(self) -> bool:
        """Check if attempt failed."""
        return self.status in (
            LoginAttemptStatus.FAILED,
            LoginAttemptStatus.LOCKED,
            LoginAttemptStatus.THROTTLED,
        )

    @classmethod
    def record_success(
        cls,
        user_id: uuid.UUID,
        email: str,
        ip_address: str,
        user_agent: str | None = None,
        device_id: str | None = None,
    ) -> LoginAttempt:
        """Record a successful login.

        Args:
            user_id: User ID.
            email: Email used.
            ip_address: Client IP.
            user_agent: Client user agent.
            device_id: Device identifier.

        Returns:
            New login attempt instance.
        """
        return cls(
            user_id=user_id,
            email=email,
            ip_address=ip_address,
            user_agent=user_agent,
            device_id=device_id,
            status=LoginAttemptStatus.SUCCESS,
        )

    @classmethod
    def record_failure(
        cls,
        email: str,
        ip_address: str,
        reason: str,
        user_agent: str | None = None,
        device_id: str | None = None,
        user_id: uuid.UUID | None = None,
    ) -> LoginAttempt:
        """Record a failed login.

        Args:
            email: Email used.
            ip_address: Client IP.
            reason: Failure reason.
            user_agent: Client user agent.
            device_id: Device identifier.
            user_id: User ID (if known).

        Returns:
            New login attempt instance.
        """
        return cls(
            user_id=user_id,
            email=email,
            ip_address=ip_address,
            user_agent=user_agent,
            device_id=device_id,
            status=LoginAttemptStatus.FAILED,
            failure_reason=reason,
        )

    @classmethod
    def record_suspicious(
        cls,
        email: str,
        ip_address: str,
        reason: str,
        risk_score: int,
        user_agent: str | None = None,
        user_id: uuid.UUID | None = None,
    ) -> LoginAttempt:
        """Record a suspicious login attempt.

        Args:
            email: Email used.
            ip_address: Client IP.
            reason: Suspicion reason.
            risk_score: Risk score (0-100).
            user_agent: Client user agent.
            user_id: User ID (if known).

        Returns:
            New login attempt instance.
        """
        return cls(
            user_id=user_id,
            email=email,
            ip_address=ip_address,
            user_agent=user_agent,
            status=LoginAttemptStatus.SUSPICIOUS,
            failure_reason=reason,
            is_suspicious=True,
            risk_score=risk_score,
        )
