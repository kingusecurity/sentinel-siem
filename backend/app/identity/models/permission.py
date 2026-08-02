"""Permission Model for Sentinel SIEM.

Permission domain model for RBAC.
"""

from __future__ import annotations

import uuid

from sqlalchemy import (
    Column,
    String,
    Boolean,
    Text,
    Index,
)
from sqlalchemy.orm import relationship

from app.infrastructure.database.base import Base, TimestampMixin


class Permission(Base, TimestampMixin):
    """Permission domain model.

    Represents a permission in the RBAC system.

    Attributes:
        id: Unique permission identifier.
        name: Permission name (unique, e.g., "assessments:create").
        description: Permission description.
        resource: Resource type (e.g., "assessments").
        action: Action type (e.g., "create", "read", "update", "delete").
        is_active: Whether permission is active.
    """

    __tablename__ = "identity_permissions"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(150), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    resource = Column(String(50), nullable=False)
    action = Column(String(50), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)

    # Relationships
    roles = relationship("RolePermission", back_populates="permission", lazy="dynamic")

    __table_args__ = (
        Index("ix_identity_permissions_resource_action", "resource", "action"),
    )

    @property
    def full_name(self) -> str:
        """Get full permission name (resource:action)."""
        return f"{self.resource}:{self.action}"

    @classmethod
    def create(cls, resource: str, action: str, description: str | None = None) -> Permission:
        """Create a new permission.

        Args:
            resource: Resource type.
            action: Action type.
            description: Optional description.

        Returns:
            New permission instance.
        """
        return cls(
            name=f"{resource}:{action}",
            resource=resource,
            action=action,
            description=description,
        )


# Pre-defined permissions for Sentinel SIEM
class PermissionDefinitions:
    """Standard permission definitions."""

    # Assessment permissions
    ASSESSMENTS_READ = ("assessments", "read", "View assessments")
    ASSESSMENTS_CREATE = ("assessments", "create", "Create assessments")
    ASSESSMENTS_UPDATE = ("assessments", "update", "Update assessments")
    ASSESSMENTS_DELETE = ("assessments", "delete", "Delete assessments")
    ASSESSMENTS_EXECUTE = ("assessments", "execute", "Execute assessment scans")

    # Asset permissions
    ASSETS_READ = ("assets", "read", "View assets")
    ASSETS_CREATE = ("assets", "create", "Create assets")
    ASSETS_UPDATE = ("assets", "update", "Update assets")
    ASSETS_DELETE = ("assets", "delete", "Delete assets")

    # Finding permissions
    FINDINGS_READ = ("findings", "read", "View findings")
    FINDINGS_CREATE = ("findings", "create", "Create findings")
    FINDINGS_UPDATE = ("findings", "update", "Update findings")
    FINDINGS_DELETE = ("findings", "delete", "Delete findings")

    # Report permissions
    REPORTS_READ = ("reports", "read", "View reports")
    REPORTS_CREATE = ("reports", "create", "Create reports")
    REPORTS_DELETE = ("reports", "delete", "Delete reports")

    # Plugin permissions
    PLUGINS_READ = ("plugins", "read", "View plugins")
    PLUGINS_INSTALL = ("plugins", "install", "Install plugins")
    PLUGINS_CONFIGURE = ("plugins", "configure", "Configure plugins")
    PLUGINS_UNINSTALL = ("plugins", "uninstall", "Uninstall plugins")

    # Organization permissions
    ORGANIZATIONS_READ = ("organizations", "read", "View organizations")
    ORGANIZATIONS_UPDATE = ("organizations", "update", "Update organization settings")

    # User management permissions
    USERS_READ = ("users", "read", "View users")
    USERS_CREATE = ("users", "create", "Create users")
    USERS_UPDATE = ("users", "update", "Update users")
    USERS_DELETE = ("users", "delete", "Delete users")

    # Role management permissions
    ROLES_READ = ("roles", "read", "View roles")
    ROLES_MANAGE = ("roles", "manage", "Manage roles and permissions")

    # System permissions
    SYSTEM_ADMIN = ("system", "admin", "System administration")
    SYSTEM_AUDIT = ("system", "audit", "View audit logs")

    @classmethod
    def all(cls) -> list[tuple[str, str, str]]:
        """Get all permission definitions.

        Returns:
            List of (resource, action, description) tuples.
        """
        return [
            getattr(cls, attr)
            for attr in dir(cls)
            if not attr.startswith("_") and isinstance(getattr(cls, attr), tuple)
        ]
