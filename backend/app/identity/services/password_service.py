"""Password Service for Sentinel SIEM.

Password management operations.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog

from app.identity.models.user import User
from app.identity.password.argon2 import Argon2Hasher
from app.identity.password.validator import PasswordValidator
from app.identity.password.history import PasswordHistoryManager
from app.identity.audit.audit_logger import AuditLogger
from app.identity.audit.events import AuditEventType

logger = structlog.get_logger()


class PasswordError(Exception):
    """Password operation error."""

    def __init__(self, message: str, code: str = "password_error") -> None:
        """Initialize the error.

        Args:
            message: Error message.
            code: Error code.
        """
        self.message = message
        self.code = code
        super().__init__(message)


class PasswordService:
    """Manages password operations.

    Example:
        password_service = PasswordService(session, policy)
        await password_service.change_password(user_id, old_password, new_password)
    """

    def __init__(
        self,
        session: Any,
        policy: Any = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        """Initialize password service.

        Args:
            session: Database session.
            policy: Password policy.
            config: Service configuration.
        """
        self._session = session
        self._policy = policy
        self._config = config or {}
        self._hasher = Argon2Hasher()
        self._validator = PasswordValidator(policy)
        self._history_manager = PasswordHistoryManager(session, policy)
        self._audit_logger: AuditLogger | None = None

    async def change_password(
        self,
        user_id: uuid.UUID,
        current_password: str,
        new_password: str,
    ) -> bool:
        """Change user password.

        Args:
            user_id: User ID.
            current_password: Current password.
            new_password: New password.

        Returns:
            True if changed successfully.

        Raises:
            PasswordError: If change fails.
        """
        # Get user
        user = await self._get_user(user_id)
        if user is None:
            raise PasswordError("User not found", "user_not_found")

        # Verify current password
        if not self._hasher.verify(user.hashed_password, current_password):
            raise PasswordError("Current password is incorrect", "invalid_password")

        # Validate new password
        await self._validate_new_password(user, new_password)

        # Check password history
        if await self._history_manager.check_reuse(user_id, new_password):
            raise PasswordError(
                "Password was recently used",
                "password_reused",
            )

        # Update password
        user.hashed_password = self._hasher.hash(new_password)
        user.password_changed_at = datetime.now(timezone.utc)

        # Record in history
        await self._history_manager.record_password(user_id, new_password)

        await self._session.commit()

        # Audit log
        if self._audit_logger:
            await self._audit_logger.log(
                event_type=AuditEventType.PASSWORD_CHANGED,
                user_id=user.id,
            )

        logger.info("Password changed", user_id=str(user_id))

        return True

    async def reset_password(
        self,
        user_id: uuid.UUID,
        new_password: str,
        reset_token: str | None = None,
    ) -> bool:
        """Reset user password.

        Args:
            user_id: User ID.
            new_password: New password.
            reset_token: Reset token for verification.

        Returns:
            True if reset successfully.

        Raises:
            PasswordError: If reset fails.
        """
        # Get user
        user = await self._get_user(user_id)
        if user is None:
            raise PasswordError("User not found", "user_not_found")

        # Validate new password
        await self._validate_new_password(user, new_password)

        # Update password
        user.hashed_password = self._hasher.hash(new_password)
        user.password_changed_at = datetime.now(timezone.utc)

        # Record in history
        await self._history_manager.record_password(user_id, new_password)

        await self._session.commit()

        # Audit log
        if self._audit_logger:
            await self._audit_logger.log(
                event_type=AuditEventType.PASSWORD_RESET,
                user_id=user.id,
                details={"initiated_by": "admin" if reset_token is None else "user"},
            )

        logger.info("Password reset", user_id=str(user_id))

        return True

    async def verify_password(
        self,
        user_id: uuid.UUID,
        password: str,
    ) -> bool:
        """Verify user password.

        Args:
            user_id: User ID.
            password: Password to verify.

        Returns:
            True if password is correct.
        """
        user = await self._get_user(user_id)
        if user is None:
            return False

        return self._hasher.verify(user.hashed_password, password)

    async def check_password_age(self, user_id: uuid.UUID) -> dict[str, Any]:
        """Check password age and expiration.

        Args:
            user_id: User ID.

        Returns:
            Password age information.
        """
        user = await self._get_user(user_id)
        if user is None:
            return {"exists": False}

        now = datetime.now(timezone.utc)
        changed_at = user.password_changed_at

        if changed_at is None:
            return {
                "exists": True,
                "age_days": None,
                "is_expired": True,
                "requires_change": True,
            }

        age_days = (now - changed_at).days
        max_age = self._policy.max_age_days if self._policy else 90

        return {
            "exists": True,
            "age_days": age_days,
            "max_age_days": max_age,
            "is_expired": age_days > max_age if max_age > 0 else False,
            "requires_change": age_days > max_age if max_age > 0 else False,
        }

    async def _validate_new_password(self, user: User, new_password: str) -> None:
        """Validate new password.

        Args:
            user: User instance.
            new_password: New password.

        Raises:
            PasswordError: If validation fails.
        """
        # Build user context for validation
        user_context = {
            "email": user.email,
            "username": user.username,
            "full_name": user.full_name,
        }

        result = self._validator.validate(new_password, user_context)

        if not result.is_valid:
            raise PasswordError(
                "Password does not meet policy requirements",
                "password_policy_violation",
            )

    async def _get_user(self, user_id: uuid.UUID) -> User | None:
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
