"""Role Model for Sentinel SIEM.

Role-based access control domain model.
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
    Index,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from app.infrastructure.database.base import Base, TimestampMixin


class Role(Base, TimestampMixin):
    """Role domain model.

    Represents a role in the RBAC system.

    Attributes:
        id: Unique role identifier.
        name: Role name (unique).
        description: Role description.
        is_system: Whether this is a built-in system role.
        is_active: Whether role is active.
        organization_id: Organization scope (null = global).
    """

    __tablename__ = "identity_roles"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(100), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    is_system = Column(Boolean, default=False, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    organization_id = Column(UUID(as_uuid=True), nullable=True)

    # Relationships
    users = relationship("UserRole", back_populates="role", lazy="dynamic")
    permissions = relationship("RolePermission", back_populates="role", lazy="selectin")

    __table_args__ = (
        Index("ix_identity_roles_name", "name"),
        Index("ix_identity_roles_organization", "organization_id"),
    )

    @property
    def permission_names(self) -> list[str]:
        """Get list of permission names for this role."""
        return [rp.permission.name for rp in self.permissions if rp.permission]

    def has_permission(self, permission_name: str) -> bool:
        """Check if role has a specific permission.

        Args:
            permission_name: Permission name to check.

        Returns:
            True if role has the permission.
        """
        return permission_name in self.permission_names


class RolePermission(Base):
    """Role-Permission association model."""

    __tablename__ = "identity_role_permissions"

    role_id = Column(UUID(as_uuid=True), ForeignKey("identity_roles.id"), primary_key=True)
    permission_id = Column(UUID(as_uuid=True), ForeignKey("identity_permissions.id"), primary_key=True)
    assigned_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    # Relationships
    role = relationship("Role", back_populates="permissions")
    permission = relationship("Permission", back_populates="roles")
