"""Authentication Service for Sentinel SIEM.

Handles user authentication flows.
"""

from __future__ import annotations

import uuid
from typing import Any
from datetime import datetime, timezone

import structlog

from app.identity.models.user import User, UserStatus
from app.identity.models.login_attempt import LoginAttempt, LoginAttemptStatus
from app.identity.password.argon2 import Argon2Hasher
from app.identity.jwt.generator import JWTGenerator
from app.identity.jwt.claims import TokenPair
from app.identity.security.lockout import AccountLockoutManager
from app.identity.security.throttling import ThrottlingManager
from app.identity.audit.audit_logger import AuditLogger
from app.identity.audit.events import AuditEventType

logger = structlog.get_logger()


class AuthenticationError(Exception):
    """Authentication error."""

    def __init__(self, message: str, code: str = "authentication_failed") -> None:
        """Initialize the error.

        Args:
            message: Error message.
            code: Error code.
        """
        self.message = message
        self.code = code
        super().__init__(message)


class AuthenticationService:
    """Handles user authentication.

    Example:
        auth_service = AuthenticationService(session, config)
        token_pair = await auth_service.login(email, password, ip_address)
    """

    def __init__(
        self,
        session: Any,
        config: dict[str, Any] | None = None,
    ) -> None:
        """Initialize authentication service.

        Args:
            session: Database session.
            config: Service configuration.
        """
        self._session = session
        self._config = config or {}
        self._hasher = Argon2Hasher()
        self._jwt_generator: JWTGenerator | None = None
        self._lockout_manager: AccountLockoutManager | None = None
        self._throttling_manager: ThrottlingManager | None = None
        self._audit_logger: AuditLogger | None = None

    async def login(
        self,
        email: str,
        password: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
        device_info: dict | None = None,
    ) -> TokenPair:
        """Authenticate user and issue tokens.

        Args:
            email: User email.
            password: User password.
            ip_address: Client IP address.
            user_agent: Client user agent.
            device_info: Device information.

        Returns:
            Token pair.

        Raises:
            AuthenticationError: If authentication fails.
        """
        # Get user by email
        user = await self._get_user_by_email(email)
        if user is None:
            await self._record_failed_attempt(email, ip_address, "user_not_found")
            raise AuthenticationError("Invalid email or password")

        # Check account status
        if not self._is_account_available(user):
            await self._record_failed_attempt(email, ip_address, "account_unavailable", user.id)
            raise AuthenticationError("Account is not available")

        # Check throttling
        if self._throttling_manager:
            if await self._throttling_manager.is_throttled(email, ip_address):
                await self._record_failed_attempt(email, ip_address, "throttled", user.id)
                raise AuthenticationError("Too many attempts. Please try again later.")

        # Check lockout
        if self._lockout_manager:
            if await self._lockout_manager.is_locked(user.id):
                await self._record_failed_attempt(email, ip_address, "account_locked", user.id)
                raise AuthenticationError("Account is locked")

        # Verify password
        if not self._hasher.verify(user.hashed_password, password):
            await self._handle_failed_login(user, ip_address)
            raise AuthenticationError("Invalid email or password")

        # Successful login
        await self._handle_successful_login(user, ip_address, user_agent, device_info)

        # Generate tokens
        token_pair = await self._generate_tokens(user)

        # Audit log
        if self._audit_logger:
            await self._audit_logger.log(
                event_type=AuditEventType.LOGIN_SUCCESS,
                user_id=user.id,
                ip_address=ip_address,
                details={"email": email},
            )

        logger.info("User logged in", user_id=str(user.id), email=email)

        return token_pair

    async def logout(
        self,
        user_id: uuid.UUID,
        session_id: uuid.UUID | None = None,
        ip_address: str | None = None,
    ) -> None:
        """Logout user.

        Args:
            user_id: User ID.
            session_id: Session to logout from.
            ip_address: Client IP address.
        """
        # Revoke session if provided
        if session_id:
            await self._revoke_session(session_id)

        # Audit log
        if self._audit_logger:
            await self._audit_logger.log(
                event_type=AuditEventType.LOGOUT,
                user_id=user_id,
                ip_address=ip_address,
                details={"session_id": str(session_id) if session_id else None},
            )

        logger.info("User logged out", user_id=str(user_id))

    async def _get_user_by_email(self, email: str) -> User | None:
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

    def _is_account_available(self, user: User) -> bool:
        """Check if account is available for login.

        Args:
            user: User instance.

        Returns:
            True if available.
        """
        return user.status in (
            UserStatus.ACTIVE,
            UserStatus.PENDING,  # Allow login for email verification
        )

    async def _handle_failed_login(
        self,
        user: User,
        ip_address: str | None,
    ) -> None:
        """Handle failed login attempt.

        Args:
            user: User instance.
            ip_address: Client IP.
        """
        user.record_failed_login()

        # Check if should lock account
        max_attempts = self._config.get("max_failed_attempts", 5)
        if user.failed_login_attempts >= max_attempts:
            lockout_duration = self._config.get("lockout_duration_minutes", 30)
            from datetime import timedelta
            lockout_until = datetime.now(timezone.utc) + timedelta(minutes=lockout_duration)
            user.lock(until=lockout_until)

            if self._audit_logger:
                await self._audit_logger.log(
                    event_type=AuditEventType.ACCOUNT_LOCKED,
                    user_id=user.id,
                    ip_address=ip_address,
                    details={"failed_attempts": user.failed_login_attempts},
                )

            logger.warning(
                "Account locked due to failed attempts",
                user_id=str(user.id),
                attempts=user.failed_login_attempts,
            )

        await self._session.commit()

        # Record failed attempt
        await self._record_failed_attempt(
            user.email, ip_address, "invalid_password", user.id
        )

    async def _handle_successful_login(
        self,
        user: User,
        ip_address: str | None,
        user_agent: str | None,
        device_info: dict | None,
    ) -> None:
        """Handle successful login.

        Args:
            user: User instance.
            ip_address: Client IP.
            user_agent: Client user agent.
            device_info: Device information.
        """
        user.record_successful_login(ip_address)

        # Reset lockout if any
        if user.status == UserStatus.LOCKED:
            user.unlock()

        await self._session.commit()

    async def _generate_tokens(self, user: User) -> TokenPair:
        """Generate tokens for user.

        Args:
            user: User instance.

        Returns:
            Token pair.
        """
        # Get user roles and permissions
        roles = [ur.role.name for ur in user.roles if ur.role]
        permissions = []
        for ur in user.roles:
            if ur.role:
                permissions.extend(ur.role.permission_names)

        return self._jwt_generator.create_token_pair(
            user_id=str(user.id),
            roles=roles,
            permissions=permissions,
            organization_id=str(user.organization_id) if user.organization_id else None,
            license_level=user.license_level,
        )

    async def _record_failed_attempt(
        self,
        email: str,
        ip_address: str | None,
        reason: str,
        user_id: uuid.UUID | None = None,
    ) -> None:
        """Record failed login attempt.

        Args:
            email: Email used.
            ip_address: Client IP.
            reason: Failure reason.
            user_id: User ID if known.
        """
        attempt = LoginAttempt.record_failure(
            email=email,
            ip_address=ip_address or "unknown",
            reason=reason,
            user_id=user_id,
        )
        self._session.add(attempt)
        await self._session.commit()

    async def _revoke_session(self, session_id: uuid.UUID) -> None:
        """Revoke a session.

        Args:
            session_id: Session ID to revoke.
        """
        from app.identity.models.session import UserSession

        query = select(UserSession).where(UserSession.id == session_id)
        result = await self._session.execute(query)
        session = result.scalar_one_or_none()

        if session:
            session.revoke(reason="user_logout")
            await self._session.commit()
