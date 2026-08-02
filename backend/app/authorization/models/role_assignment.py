"""Role Assignment Model for Sentinel SIEM.

Role assignment domain model for RBAC.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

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
from sqlalchemy.orm import relationship

from app.infrastructure.database.base import Base, TimestampMixin


class RoleScope(str, Enum):
    """Role assignment scope."""

    GLOBAL = "global"
    ORGANIZATION = "organization"
    PROJECT = "project"
    ASSESSMENT = "assessment"


class AssignmentStatus(str, Enum):
    """Assignment status."""

    ACTIVE = "active"
    INACTIVE = "inactive"
    PENDING = "pending"
    EXPIRED = "expired"


class RoleAssignment(Base, TimestampMixin):
    """Role assignment domain model.

    Represents a role assignment to a user with optional scope.

    Attributes:
        id: Unique assignment identifier.
        user_id: User receiving the role.
        role_id: Role being assigned.
        assigned_by: User who made the assignment.
        scope: Assignment scope.
        scope_id: Specific resource ID for scoped assignments.
        organization_id: Organization context.
        status: Assignment status.
        expires_at: Optional expiration timestamp.
        metadata_: Additional assignment metadata.
    """

    __tablename__ = "authorization_role_assignments"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("identity_users.id"), nullable=False)
    role_id = Column(UUID(as_uuid=True), ForeignKey("identity_roles.id"), nullable=False)
    assigned_by = Column(UUID(as_uuid=True), ForeignKey("identity_users.id"), nullable=True)
    scope = Column(String(50), default=RoleScope.GLOBAL, nullable=False)
    scope_id = Column(UUID(as_uuid=True), nullable=True)
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=True)
    status = Column(String(20), default=AssignmentStatus.ACTIVE, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    metadata_ = Column("metadata", JSONB, nullable=True)

    # Relationships
    user = relationship("User", foreign_keys=[user_id])
    role = relationship("Role", back_populates="assignments")
    assigned_by_user = relationship("User", foreign_keys=[assigned_by])

    __table_args__ = (
        Index("ix_role_assignments_user", "user_id"),
        Index("ix_role_assignments_role", "role_id"),
        Index("ix_role_assignments_organization", "organization_id"),
        Index("ix_role_assignments_status", "status"),
    )

    @property
    def is_active(self) -> bool:
        """Check if assignment is active."""
        if self.status != AssignmentStatus.ACTIVE:
            return False
        if self.expires_at and datetime.now(timezone.utc) > self.expires_at:
            return False
        return True

    @property
    def is_expired(self) -> bool:
        """Check if assignment has expired."""
        if self.expires_at is None:
            return False
        return datetime.now(timezone.utc) > self.expires_at

    def activate(self) -> None:
        """Activate the assignment."""
        self.status = AssignmentStatus.ACTIVE

    def deactivate(self) -> None:
        """Deactivate the assignment."""
        self.status = AssignmentStatus.INACTIVE

    def expire(self) -> None:
        """Mark assignment as expired."""
        self.status = AssignmentStatus.EXPIRED
        self.expires_at = datetime.now(timezone.utc)

    @classmethod
    def create(
        cls,
        user_id: uuid.UUID,
        role_id: uuid.UUID,
        assigned_by: uuid.UUID | None = None,
        scope: RoleScope = RoleScope.GLOBAL,
        scope_id: uuid.UUID | None = None,
        organization_id: uuid.UUID | None = None,
        expires_at: datetime | None = None,
    ) -> RoleAssignment:
        """Create a new role assignment.

        Args:
            user_id: User ID.
            role_id: Role ID.
            assigned_by: Assigner user ID.
            scope: Assignment scope.
            scope_id: Scoped resource ID.
            organization_id: Organization ID.
            expires_at: Expiration timestamp.

        Returns:
            New role assignment.
        """
        return cls(
            user_id=user_id,
            role_id=role_id,
            assigned_by=assigned_by,
            scope=scope,
            scope_id=scope_id,
            organization_id=organization_id,
            expires_at=expires_at,
        )
