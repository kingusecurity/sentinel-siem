"""Identity Service for Sentinel SIEM.

User identity management operations.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog

from app.identity.models.user import User, UserStatus
from app.identity.models.role import Role
from app.identity.password.argon2 import Argon2Hasher
from app.identity.password.validator import PasswordValidator
from app.identity.audit.audit_logger import AuditLogger
from app.identity.audit.events import AuditEventType

logger = structlog.get_logger()


class IdentityError(Exception):
    """Identity operation error."""

    def __init__(self, message: str, code: str = "identity_error") -> None:
        """Initialize the error.

        Args:
            message: Error message.
            code: Error code.
        """
        self.message = message
        self.code = code
        super().__init__(message)


class IdentityService:
    """Manages user identity operations.

    Example:
        identity_service = IdentityService(session)
        user = await identity_service.create_user(data)
    """

    def __init__(
        self,
        session: Any,
        config: dict[str, Any] | None = None,
    ) -> None:
        """Initialize identity service.

        Args:
            session: Database session.
            config: Service configuration.
        """
        self._session = session
        self._config = config or {}
        self._hasher = Argon2Hasher()
        self._password_validator = PasswordValidator()
        self._audit_logger: AuditLogger | None = None

    async def create_user(
        self,
        email: str,
        password: str,
        username: str | None = None,
        full_name: str | None = None,
        organization_id: uuid.UUID | None = None,
        role_names: list[str] | None = None,
    ) -> User:
        """Create a new user.

        Args:
            email: User email.
            password: User password.
            username: Username (defaults to email).
            full_name: User's full name.
            organization_id: Organization ID.
            role_names: Role names to assign.

        Returns:
            Created user.

        Raises:
            IdentityError: If creation fails.
        """
        # Validate email uniqueness
        if await self._email_exists(email):
            raise IdentityError("Email already exists", "email_exists")

        # Validate username if provided
        if username and await self._username_exists(username):
            raise IdentityError("Username already exists", "username_exists")

        # Validate password
        password_result = self._password_validator.validate(password)
        if not password_result.is_valid:
            raise IdentityError(
                "Password does not meet policy requirements",
                "password_policy_violation",
            )

        # Hash password
        hashed_password = self._hasher.hash(password)

        # Create user
        user = User(
            email=email.lower(),
            username=username or email.lower().split("@")[0],
            hashed_password=hashed_password,
            full_name=full_name,
            organization_id=organization_id,
            status=UserStatus.ACTIVE,
        )

        self._session.add(user)
        await self._session.flush()

        # Assign roles
        if role_names:
            await self._assign_roles(user, role_names)

        await self._session.commit()

        # Audit log
        if self._audit_logger:
            await self._audit_logger.log(
                event_type=AuditEventType.USER_CREATED,
                user_id=user.id,
                details={"email": email},
            )

        logger.info("User created", user_id=str(user.id), email=email)

        return user

    async def get_user(self, user_id: uuid.UUID) -> User | None:
        """Get user by ID.

        Args:
            user_id: User ID.

        Returns:
            User or None.
        """
        from sqlalchemy import select

        query = select(User).where(User.id == user_id)
        result = await self._session.execute(query)
        return result.scalar_one_or_none()

    async def get_user_by_email(self, email: str) -> User | None:
        """Get user by email.

        Args:
            email: User email.

        Returns:
            User or None.
        """
        from sqlalchemy import select

        query = select(User).where(User.email == email.lower())
        result = await self._session.execute(query)
        return result.scalar_one_or_none()

    async def update_user(
        self,
        user_id: uuid.UUID,
        **kwargs: Any,
    ) -> User | None:
        """Update user attributes.

        Args:
            user_id: User ID.
            **kwargs: Attributes to update.

        Returns:
            Updated user or None.
        """
        user = await self.get_user(user_id)
        if user is None:
            return None

        for key, value in kwargs.items():
            if hasattr(user, key) and key not in ("id", "hashed_password", "created_at"):
                setattr(user, key, value)

        await self._session.commit()

        # Audit log
        if self._audit_logger:
            await self._audit_logger.log(
                event_type=AuditEventType.USER_UPDATED,
                user_id=user.id,
                details={"fields": list(kwargs.keys())},
            )

        return user

    async def deactivate_user(self, user_id: uuid.UUID) -> bool:
        """Deactivate a user account.

        Args:
            user_id: User ID.

        Returns:
            True if deactivated.
        """
        user = await self.get_user(user_id)
        if user is None:
            return False

        user.status = UserStatus.INACTIVE
        await self._session.commit()

        # Audit log
        if self._audit_logger:
            await self._audit_logger.log(
                event_type=AuditEventType.USER_DEACTIVATED,
                user_id=user.id,
            )

        return True

    async def assign_role(
        self,
        user_id: uuid.UUID,
        role_name: str,
    ) -> bool:
        """Assign a role to user.

        Args:
            user_id: User ID.
            role_name: Role name.

        Returns:
            True if assigned.
        """
        user = await self.get_user(user_id)
        if user is None:
            return False

        role = await self._get_role_by_name(role_name)
        if role is None:
            return False

        # Check if already assigned
        from app.identity.models.user import UserRole
        existing = await self._session.execute(
            select(UserRole).where(
                UserRole.user_id == user_id,
                UserRole.role_id == role.id,
            )
        )
        if existing.scalar_one_or_none():
            return True

        # Assign role
        user_role = UserRole(user_id=user_id, role_id=role.id)
        self._session.add(user_role)
        await self._session.commit()

        return True

    async def remove_role(
        self,
        user_id: uuid.UUID,
        role_name: str,
    ) -> bool:
        """Remove a role from user.

        Args:
            user_id: User ID.
            role_name: Role name.

        Returns:
            True if removed.
        """
        from app.identity.models.user import UserRole

        role = await self._get_role_by_name(role_name)
        if role is None:
            return False

        query = delete(UserRole).where(
            UserRole.user_id == user_id,
            UserRole.role_id == role.id,
        )
        result = await self._session.execute(query)

        return result.rowcount > 0

    async def _email_exists(self, email: str) -> bool:
        """Check if email exists.

        Args:
            email: Email to check.

        Returns:
            True if exists.
        """
        from sqlalchemy import select

        query = select(User.id).where(User.email == email.lower())
        result = await self._session.execute(query)
        return result.scalar_one_or_none() is not None

    async def _username_exists(self, username: str) -> bool:
        """Check if username exists.

        Args:
            username: Username to check.

        Returns:
            True if exists.
        """
        from sqlalchemy import select

        query = select(User.id).where(User.username == username.lower())
        result = await self._session.execute(query)
        return result.scalar_one_or_none() is not None

    async def _get_role_by_name(self, name: str) -> Role | None:
        """Get role by name.

        Args:
            name: Role name.

        Returns:
            Role or None.
        """
        from sqlalchemy import select

        query = select(Role).where(Role.name == name)
        result = await self._session.execute(query)
        return result.scalar_one_or_none()

    async def _assign_roles(self, user: User, role_names: list[str]) -> None:
        """Assign roles to user.

        Args:
            user: User instance.
            role_names: Role names to assign.
        """
        from app.identity.models.user import UserRole

        for role_name in role_names:
            role = await self._get_role_by_name(role_name)
            if role:
                user_role = UserRole(user_id=user.id, role_id=role.id)
                self._session.add(user_role)
