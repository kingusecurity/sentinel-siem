"""Token Service for Sentinel SIEM.

JWT token management operations.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog

from app.identity.jwt.generator import JWTGenerator
from app.identity.jwt.validator import JWTValidator, JWTValidationError
from app.identity.jwt.claims import JWTClaims, TokenPair
from app.identity.models.refresh_token import RefreshToken
from app.identity.audit.audit_logger import AuditLogger
from app.identity.audit.events import AuditEventType

logger = structlog.get_logger()


class TokenError(Exception):
    """Token operation error."""

    def __init__(self, message: str, code: str = "token_error") -> None:
        """Initialize the error.

        Args:
            message: Error message.
            code: Error code.
        """
        self.message = message
        self.code = code
        super().__init__(message)


class TokenService:
    """Manages JWT token operations.

    Example:
        token_service = TokenService(generator, validator, session)
        new_pair = await token_service.refresh_token(refresh_token)
    """

    def __init__(
        self,
        generator: JWTGenerator,
        validator: JWTValidator,
        session: Any,
        config: dict[str, Any] | None = None,
    ) -> None:
        """Initialize token service.

        Args:
            generator: JWT generator.
            validator: JWT validator.
            session: Database session.
            config: Service configuration.
        """
        self._generator = generator
        self._validator = validator
        self._session = session
        self._config = config or {}
        self._audit_logger: AuditLogger | None = None

    async def refresh_token(
        self,
        refresh_token: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> TokenPair:
        """Refresh access token using refresh token.

        Args:
            refresh_token: Refresh token string.
            ip_address: Client IP.
            user_agent: Client user agent.

        Returns:
            New token pair.

        Raises:
            TokenError: If refresh fails.
        """
        try:
            # Validate refresh token
            claims = self._validator.validate_refresh_token(refresh_token)
        except JWTValidationError as e:
            raise TokenError(str(e.code), e.code)

        # Get stored refresh token
        stored_token = await self._get_stored_token(claims.jti)
        if stored_token is None:
            raise TokenError("Refresh token not found", "token_not_found")

        # Check if token is revoked
        if stored_token.is_revoked:
            # Possible token reuse attack - revoke entire family
            await self._revoke_token_family(stored_token.family)

            if self._audit_logger:
                await self._audit_logger.log(
                    event_type=AuditEventType.TOKEN_REFRESH_ABUSE,
                    user_id=uuid.UUID(claims.sub),
                    ip_address=ip_address,
                    details={"token_family": stored_token.family},
                )

            raise TokenError("Token has been revoked", "token_revoked")

        # Check token family
        if not await self._is_family_valid(stored_token.family, stored_token.id):
            await self._revoke_token_family(stored_token.family)
            raise TokenError("Token family compromised", "family_compromised")

        # Get user claims for new tokens
        user_id = claims.sub

        # Generate new token pair
        new_pair = self._generator.create_token_pair(
            user_id=user_id,
            roles=claims.roles,
            permissions=claims.permissions,
            organization_id=claims.organization_id,
            license_level=claims.license_level,
            session_id=claims.sid,
        )

        # Revoke old refresh token
        new_token_claims = self._validator.validate_refresh_token(new_pair.refresh_token)
        stored_token.revoke(
            reason="token_rotation",
            replaced_by=uuid.UUID(new_token_claims.jti),
        )

        # Store new refresh token
        await self._store_refresh_token(
            token_hash=self._hash_token(new_pair.refresh_token),
            user_id=uuid.UUID(user_id),
            token_id=new_token_claims.jti,
            family=stored_token.family,
            ip_address=ip_address,
            user_agent=user_agent,
            session_id=uuid.UUID(claims.sid) if claims.sid else None,
        )

        # Increment usage
        stored_token.increment_usage()

        await self._session.commit()

        # Audit log
        if self._audit_logger:
            await self._audit_logger.log(
                event_type=AuditEventType.TOKEN_REFRESHED,
                user_id=uuid.UUID(user_id),
                ip_address=ip_address,
            )

        logger.info("Token refreshed", user_id=user_id)

        return new_pair

    async def revoke_token(
        self,
        token_jti: str,
        reason: str = "user_logout",
    ) -> bool:
        """Revoke a token.

        Args:
            token_jti: Token JTI.
            reason: Revocation reason.

        Returns:
            True if revoked.
        """
        # Revoke in validator
        self._validator.revoke_token(token_jti)

        # Revoke in database
        token = await self._get_stored_token(token_jti)
        if token:
            token.revoke(reason=reason)
            await self._session.commit()
            return True

        return False

    async def revoke_user_tokens(
        self,
        user_id: uuid.UUID,
        reason: str = "security",
    ) -> int:
        """Revoke all tokens for a user.

        Args:
            user_id: User ID.
            reason: Revocation reason.

        Returns:
            Number of tokens revoked.
        """
        from sqlalchemy import select, update

        query = (
            update(RefreshToken)
            .where(
                RefreshToken.user_id == user_id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(
                revoked_at=datetime.now(timezone.utc),
                revoked_reason=reason,
            )
        )

        result = await self._session.execute(query)
        await self._session.commit()

        return result.rowcount

    async def validate_access_token(self, token: str) -> JWTClaims:
        """Validate an access token.

        Args:
            token: Access token string.

        Returns:
            Validated claims.

        Raises:
            TokenError: If validation fails.
        """
        try:
            return self._validator.validate_access_token(token)
        except JWTValidationError as e:
            raise TokenError(str(e.code), e.code)

    async def _get_stored_token(self, token_id: str) -> RefreshToken | None:
        """Get stored refresh token by ID.

        Args:
            token_id: Token ID.

        Returns:
            RefreshToken or None.
        """
        from sqlalchemy import select

        query = select(RefreshToken).where(RefreshToken.id == token_id)
        result = await self._session.execute(query)
        return result.scalar_one_or_none()

    async def _store_refresh_token(
        self,
        token_hash: str,
        user_id: uuid.UUID,
        token_id: str,
        family: str,
        ip_address: str | None,
        user_agent: str | None,
        session_id: uuid.UUID | None,
    ) -> RefreshToken:
        """Store refresh token.

        Args:
            token_hash: Hashed token.
            user_id: User ID.
            token_id: Token ID.
            family: Token family.
            ip_address: Client IP.
            user_agent: Client user agent.
            session_id: Session ID.

        Returns:
            Stored RefreshToken.
        """
        token = RefreshToken.create(
            user_id=user_id,
            token_hash=token_hash,
            family=family,
            ip_address=ip_address,
            user_agent=user_agent,
            session_id=session_id,
        )
        token.id = token_id

        self._session.add(token)
        return token

    async def _is_family_valid(self, family: str, current_token_id: str) -> bool:
        """Check if token family is valid.

        Args:
            family: Token family.
            current_token_id: Current token ID.

        Returns:
            True if family is valid.
        """
        from sqlalchemy import select

        query = (
            select(RefreshToken)
            .where(
                RefreshToken.family == family,
                RefreshToken.id != current_token_id,
                RefreshToken.revoked_at.isnot(None),
            )
            .limit(1)
        )

        result = await self._session.execute(query)
        return result.scalar_one_or_none() is None

    async def _revoke_token_family(self, family: str) -> None:
        """Revoke all tokens in a family.

        Args:
            family: Token family.
        """
        from sqlalchemy import update

        query = (
            update(RefreshToken)
            .where(
                RefreshToken.family == family,
                RefreshToken.revoked_at.is_(None),
            )
            .values(
                revoked_at=datetime.now(timezone.utc),
                revoked_reason="family_compromised",
            )
        )

        await self._session.execute(query)

    def _hash_token(self, token: str) -> str:
        """Hash a token for storage.

        Args:
            token: Raw token.

        Returns:
            Hashed token.
        """
        import hashlib
        return hashlib.sha256(token.encode()).hexdigest()
