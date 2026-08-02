"""JWT Generator for Sentinel SIEM.

Generates JWT tokens.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone, timedelta
from typing import Any

from jose import jwt, JWTError

from app.identity.jwt.claims import JWTClaims, TokenPair
from app.identity.jwt.keys import KeyManager
from app.identity.jwt.algorithms import AlgorithmManager


class JWTGenerator:
    """Generates JWT tokens.

    Example:
        generator = JWTGenerator(key_manager, config)
        token_pair = generator.create_token_pair(claims)
    """

    def __init__(
        self,
        key_manager: KeyManager,
        config: Any = None,
    ) -> None:
        """Initialize JWT generator.

        Args:
            key_manager: Key manager instance.
            config: JWT configuration.
        """
        self._key_manager = key_manager
        self._config = config or self._default_config()

    def _default_config(self) -> dict[str, Any]:
        """Get default configuration.

        Returns:
            Default config dictionary.
        """
        return {
            "algorithm": "RS256",
            "access_token_ttl": 3600,  # 1 hour
            "refresh_token_ttl": 2592000,  # 30 days
            "issuer": "sentinel-siem",
            "audience": "sentinel-siem-api",
        }

    def create_access_token(
        self,
        user_id: str,
        roles: list[str] | None = None,
        permissions: list[str] | None = None,
        organization_id: str | None = None,
        license_level: str = "free",
        session_id: str | None = None,
        ttl_seconds: int | None = None,
    ) -> str:
        """Create an access token.

        Args:
            user_id: User ID.
            roles: User roles.
            permissions: User permissions.
            organization_id: Organization ID.
            license_level: License tier.
            session_id: Session ID.
            ttl_seconds: Time to live in seconds.

        Returns:
            JWT access token string.
        """
        now = datetime.now(timezone.utc)
        ttl = ttl_seconds or self._config["access_token_ttl"]

        claims = JWTClaims(
            sub=user_id,
            iss=self._config["issuer"],
            aud=self._config["audience"],
            exp=now + timedelta(seconds=ttl),
            iat=now,
            nbf=now,
            jti=str(uuid.uuid4()),
            sid=session_id,
            roles=roles or [],
            permissions=permissions or [],
            organization_id=organization_id,
            license_level=license_level,
            token_type="access",
        )

        return self._encode_token(claims)

    def create_refresh_token(
        self,
        user_id: str,
        session_id: str | None = None,
        family: str | None = None,
        ttl_seconds: int | None = None,
    ) -> tuple[str, str]:
        """Create a refresh token.

        Args:
            user_id: User ID.
            session_id: Session ID.
            family: Token family.
            ttl_seconds: Time to live in seconds.

        Returns:
            Tuple of (raw_token, token_id).
        """
        now = datetime.now(timezone.utc)
        ttl = ttl_seconds or self._config["refresh_token_ttl"]
        token_id = str(uuid.uuid4())

        claims = JWTClaims(
            sub=user_id,
            iss=self._config["issuer"],
            aud=self._config["audience"],
            exp=now + timedelta(seconds=ttl),
            iat=now,
            nbf=now,
            jti=token_id,
            sid=session_id,
            token_type="refresh",
        )

        token = self._encode_token(claims)
        return token, token_id

    def create_token_pair(
        self,
        user_id: str,
        roles: list[str] | None = None,
        permissions: list[str] | None = None,
        organization_id: str | None = None,
        license_level: str = "free",
        session_id: str | None = None,
    ) -> TokenPair:
        """Create access and refresh token pair.

        Args:
            user_id: User ID.
            roles: User roles.
            permissions: User permissions.
            organization_id: Organization ID.
            license_level: License tier.
            session_id: Session ID.

        Returns:
            TokenPair with both tokens.
        """
        access_token = self.create_access_token(
            user_id=user_id,
            roles=roles,
            permissions=permissions,
            organization_id=organization_id,
            license_level=license_level,
            session_id=session_id,
        )

        refresh_token, _ = self.create_refresh_token(
            user_id=user_id,
            session_id=session_id,
        )

        return TokenPair(
            access_token=access_token,
            refresh_token=refresh_token,
            token_type="Bearer",
            expires_in=self._config["access_token_ttl"],
        )

    def _encode_token(self, claims: JWTClaims) -> str:
        """Encode claims into JWT token.

        Args:
            claims: Token claims.

        Returns:
            Encoded JWT string.
        """
        key_pair = self._key_manager.get_current_key_pair()
        payload = claims.to_dict()

        return jwt.encode(
            payload,
            key_pair.private_key,
            algorithm=key_pair.algorithm,
            headers={"kid": key_pair.key_id},
        )
