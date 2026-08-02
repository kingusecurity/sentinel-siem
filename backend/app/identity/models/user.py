"""User Model for Sentinel SIEM.

User identity domain model.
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
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from app.infrastructure.database.base import Base, TimestampMixin, SoftDeleteMixin


class UserStatus(str, Enum):
    """User status enumeration."""

    ACTIVE = "active"
    INACTIVE = "inactive"
    LOCKED = "locked"
    PENDING = "pending"
    SUSPENDED = "suspended"


class User(Base, TimestampMixin, SoftDeleteMixin):
    """User domain model.

    Represents a user identity in the system.

    Attributes:
        id: Unique user identifier.
        email: User email address (unique).
        username: Username (unique).
        hashed_password: Argon2id hashed password.
        full_name: User's full name.
        status: User account status.
        is_email_verified: Whether email is verified.
        last_login_at: Timestamp of last successful login.
        last_login_ip: IP address of last login.
        failed_login_attempts: Count of consecutive failed logins.
        locked_until: Timestamp when lockout expires.
        organization_id: Associated organization.
        license_level: User's license tier.
        password_changed_at: When password was last changed.
        mfa_enabled: Whether MFA is enabled (future extension).
        mfa_secret: MFA secret key (encrypted, future extension).
    """

    __tablename__ = "identity_users"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email = Column(String(255), unique=True, nullable=False, index=True)
    username = Column(String(100), unique=True, nullable=False, index=True)
    hashed_password = Column(String(255), nullable=False)
    full_name = Column(String(255), nullable=True)
    status = Column(String(20), default=UserStatus.ACTIVE, nullable=False)
    is_email_verified = Column(Boolean, default=False, nullable=False)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    last_login_ip = Column(String(45), nullable=True)
    failed_login_attempts = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=True)
    license_level = Column(String(50), default="free", nullable=False)
    password_changed_at = Column(DateTime(timezone=True), nullable=True)
    mfa_enabled = Column(Boolean, default=False, nullable=False)
    mfa_secret = Column(String(255), nullable=True)

    # Relationships
    roles = relationship("UserRole", back_populates="user", lazy="selectin")
    sessions = relationship("UserSession", back_populates="user", lazy="dynamic")
    refresh_tokens = relationship("RefreshToken", back_populates="user", lazy="dynamic")
    login_attempts = relationship("LoginAttempt", back_populates="user", lazy="dynamic")
    password_history = relationship("PasswordHistory", back_populates="user", lazy="dynamic")

    __table_args__ = (
        Index("ix_identity_users_status", "status"),
        Index("ix_identity_users_organization", "organization_id"),
    )

    @property
    def is_active(self) -> bool:
        """Check if user account is active."""
        return self.status == UserStatus.ACTIVE

    @property
    def is_locked(self) -> bool:
        """Check if user account is locked."""
        if self.status != UserStatus.LOCKED:
            return False
        if self.locked_until is None:
            return True
        return datetime.now(timezone.utc) < self.locked_until

    def lock(self, until: datetime | None = None) -> None:
        """Lock the user account.

        Args:
            until: When to automatically unlock. None = permanent.
        """
        self.status = UserStatus.LOCKED
        self.locked_until = until

    def unlock(self) -> None:
        """Unlock the user account."""
        self.status = UserStatus.ACTIVE
        self.locked_until = None
        self.failed_login_attempts = 0

    def record_failed_login(self) -> None:
        """Record a failed login attempt."""
        self.failed_login_attempts += 1

    def reset_failed_login_attempts(self) -> None:
        """Reset failed login counter."""
        self.failed_login_attempts = 0

    def record_successful_login(self, ip_address: str | None = None) -> None:
        """Record a successful login.

        Args:
            ip_address: Login IP address.
        """
        self.last_login_at = datetime.now(timezone.utc)
        self.last_login_ip = ip_address
        self.failed_login_attempts = 0


class UserRole(Base):
    """User-Role association model."""

    __tablename__ = "identity_user_roles"

    user_id = Column(UUID(as_uuid=True), ForeignKey("identity_users.id"), primary_key=True)
    role_id = Column(UUID(as_uuid=True), ForeignKey("identity_roles.id"), primary_key=True)
    assigned_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    assigned_by = Column(UUID(as_uuid=True), nullable=True)

    # Relationships
    user = relationship("User", back_populates="roles")
    role = relationship("Role", back_populates="users")
