"""User entity for Sentinel SIEM.

Represents a system user with roles and permissions.
No infrastructure dependencies.

Example:
    user = User.create(
        email=Email("admin@example.com"),
        name="John Doe"
    )
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from app.domain.common.entity import Entity
from app.domain.common.identifier import Identifier
from app.domain.common.exceptions import BusinessRuleError, ValidationError
from app.domain.common.constants import MAX_NAME_LENGTH
from app.domain.value_objects.email import Email


class UserId(Identifier):
    """Strongly typed identifier for users."""
    pass


class UserRole(Enum):
    """User role enumeration."""
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"
    API = "api"


@dataclass
class User(Entity):
    """User entity.

    Represents a system user with authentication and authorization.

    Business Rules:
    - A user must have an email address
    - Email must be unique
    - Users can have multiple roles
    - Inactive users cannot perform actions
    """

    id: UserId = field(default_factory=UserId.generate)
    email: Email | None = None
    name: str = ""
    roles: list[UserRole] = field(default_factory=list)
    is_active: bool = True
    last_login_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        """Validate the user."""
        if not self.email:
            raise ValidationError("User.email", "Email cannot be empty")

        if not self.name:
            raise ValidationError("User.name", "Name cannot be empty")

        if len(self.name) > MAX_NAME_LENGTH:
            raise ValidationError(
                "User.name",
                f"Name exceeds maximum length of {MAX_NAME_LENGTH}"
            )

    @classmethod
    def create(
        cls,
        email: Email,
        name: str,
        roles: list[UserRole] | None = None,
    ) -> User:
        """Create a new user.

        Args:
            email: The user's email.
            name: The user's name.
            roles: Optional roles.

        Returns:
            A new User instance.
        """
        return cls(
            email=email,
            name=name,
            roles=roles or [UserRole.ANALYST],
        )

    def add_role(self, role: UserRole) -> None:
        """Add a role to the user."""
        if role not in self.roles:
            self.roles.append(role)
            self.updated_at = datetime.now(timezone.utc)

    def remove_role(self, role: UserRole) -> None:
        """Remove a role from the user."""
        if role in self.roles:
            self.roles.remove(role)
            self.updated_at = datetime.now(timezone.utc)

    def deactivate(self) -> None:
        """Deactivate the user."""
        self.is_active = False
        self.updated_at = datetime.now(timezone.utc)

    def activate(self) -> None:
        """Activate the user."""
        self.is_active = True
        self.updated_at = datetime.now(timezone.utc)

    def record_login(self) -> None:
        """Record a login event."""
        self.last_login_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)

    @property
    def is_admin(self) -> bool:
        return UserRole.ADMIN in self.roles

    @property
    def is_analyst(self) -> bool:
        return UserRole.ANALYST in self.roles

    @property
    def is_viewer(self) -> bool:
        return UserRole.VIEWER in self.roles

    def has_role(self, role: UserRole) -> bool:
        return role in self.roles

    def has_permission(self, permission: str) -> bool:
        """Check if user has a specific permission."""
        permissions = {
            UserRole.ADMIN: {"read", "write", "delete", "admin", "manage_users"},
            UserRole.ANALYST: {"read", "write", "create_assessment"},
            UserRole.VIEWER: {"read"},
            UserRole.API: {"read", "write", "api_access"},
        }
        user_permissions = set()
        for role in self.roles:
            user_permissions.update(permissions.get(role, set()))
        return permission in user_permissions
