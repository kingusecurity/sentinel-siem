"""Permission Assignment Model for Sentinel SIEM.

Direct permission assignment domain model.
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


class PermissionScope(str, Enum):
    """Permission assignment scope."""

    GLOBAL = "global"
    ORGANIZATION = "organization"
    PROJECT = "project"
    RESOURCE = "resource"


class PermissionAssignment(Base, TimestampMixin):
    """Permission assignment domain model.

    Represents a direct permission assignment to a user.

    Attributes:
        id: Unique assignment identifier.
        user_id: User receiving the permission.
        permission_id: Permission being assigned.
        assigned_by: User who made the assignment.
        scope: Assignment scope.
        scope_id: Specific resource ID.
        organization_id: Organization context.
        conditions: Optional conditions for the assignment.
        expires_at: Optional expiration timestamp.
        is_active: Whether assignment is active.
    """

    __tablename__ = "authorization_permission_assignments"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("identity_users.id"), nullable=False)
    permission_id = Column(UUID(as_uuid=True), ForeignKey("identity_permissions.id"), nullable=False)
    assigned_by = Column(UUID(as_uuid=True), ForeignKey("identity_users.id"), nullable=True)
    scope = Column(String(50), default=PermissionScope.GLOBAL, nullable=False)
    scope_id = Column(UUID(as_uuid=True), nullable=True)
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=True)
    conditions = Column(JSONB, nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)

    # Relationships
    user = relationship("User", foreign_keys=[user_id])
    permission = relationship("Permission")
    assigned_by_user = relationship("User", foreign_keys=[assigned_by])

    __table_args__ = (
        Index("ix_permission_assignments_user", "user_id"),
        Index("ix_permission_assignments_permission", "permission_id"),
        Index("ix_permission_assignments_organization", "organization_id"),
    )

    @property
    def is_valid(self) -> bool:
        """Check if assignment is valid."""
        if not self.is_active:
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

    @classmethod
    def create(
        cls,
        user_id: uuid.UUID,
        permission_id: uuid.UUID,
        assigned_by: uuid.UUID | None = None,
        scope: PermissionScope = PermissionScope.GLOBAL,
        scope_id: uuid.UUID | None = None,
        organization_id: uuid.UUID | None = None,
        conditions: dict[str, Any] | None = None,
        expires_at: datetime | None = None,
    ) -> PermissionAssignment:
        """Create a new permission assignment.

        Args:
            user_id: User ID.
            permission_id: Permission ID.
            assigned_by: Assigner user ID.
            scope: Assignment scope.
            scope_id: Scoped resource ID.
            organization_id: Organization ID.
            conditions: Assignment conditions.
            expires_at: Expiration timestamp.

        Returns:
            New permission assignment.
        """
        return cls(
            user_id=user_id,
            permission_id=permission_id,
            assigned_by=assigned_by,
            scope=scope,
            scope_id=scope_id,
            organization_id=organization_id,
            conditions=conditions,
            expires_at=expires_at,
        )
