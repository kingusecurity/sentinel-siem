"""Resource Model for Sentinel SIEM.

Resource authorization domain model.
"""

from __future__ import annotations

import uuid
from enum import Enum
from typing import Any
from dataclasses import dataclass, field


class ResourceType(str, Enum):
    """Resource types for authorization."""

    SYSTEM = "system"
    ORGANIZATION = "organization"
    USER = "user"
    ROLE = "role"
    ASSESSMENT = "assessment"
    ASSET = "asset"
    FINDING = "finding"
    REPORT = "report"
    PLUGIN = "plugin"
    API_KEY = "api_key"
    SESSION = "session"


class ResourceAction(str, Enum):
    """Resource actions for authorization."""

    CREATE = "create"
    READ = "read"
    UPDATE = "update"
    DELETE = "delete"
    EXECUTE = "execute"
    MANAGE = "manage"
    ASSIGN = "assign"
    EXPORT = "export"
    IMPORT = "import"
    PUBLISH = "publish"
    CONFIGURE = "configure"


@dataclass
class Resource:
    """Resource for authorization.

    Represents a resource being authorized.

    Attributes:
        type: Resource type.
        id: Resource identifier.
        organization_id: Owning organization.
        owner_id: Resource owner.
        parent_id: Parent resource.
        attributes: Additional resource attributes.
    """

    type: ResourceType
    id: str | None = None
    organization_id: str | None = None
    owner_id: str | None = None
    parent_id: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_context(self) -> dict[str, Any]:
        """Convert to authorization context.

        Returns:
            Resource context dictionary.
        """
        return {
            "resource_type": self.type.value,
            "resource_id": self.id,
            "organization_id": self.organization_id,
            "owner_id": self.owner_id,
            "parent_id": self.parent_id,
            **self.attributes,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Resource:
        """Create resource from dictionary.

        Args:
            data: Resource data.

        Returns:
            Resource instance.
        """
        return cls(
            type=ResourceType(data.get("type", ResourceType.SYSTEM)),
            id=data.get("id"),
            organization_id=data.get("organization_id"),
            owner_id=data.get("owner_id"),
            parent_id=data.get("parent_id"),
            attributes=data.get("attributes", {}),
        )


@dataclass
class ResourcePermission:
    """Resource permission pair.

    Represents a permission on a specific resource.

    Attributes:
        resource: Target resource.
        action: Requested action.
    """

    resource: Resource
    action: ResourceAction

    def to_key(self) -> str:
        """Generate permission key.

        Returns:
            Permission key string.
        """
        return f"{self.resource.type.value}:{self.action.value}"


@dataclass
class AuthorizationContext:
    """Authorization evaluation context.

    Contains all information needed for authorization decisions.

    Attributes:
        user_id: User ID.
        roles: User roles.
        permissions: User permissions.
        resource: Target resource.
        action: Requested action.
        organization_id: Organization context.
        license_level: User license tier.
        ip_address: Client IP.
        additional: Additional context.
    """

    user_id: str
    roles: list[str] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)
    resource: Resource | None = None
    action: ResourceAction | None = None
    organization_id: str | None = None
    license_level: str = "free"
    ip_address: str | None = None
    additional: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Context as dictionary.
        """
        data = {
            "user_id": self.user_id,
            "roles": self.roles,
            "permissions": self.permissions,
            "organization_id": self.organization_id,
            "license_level": self.license_level,
            "ip_address": self.ip_address,
            **self.additional,
        }

        if self.resource:
            data.update(self.resource.to_context())

        if self.action:
            data["action"] = self.action.value

        return data
