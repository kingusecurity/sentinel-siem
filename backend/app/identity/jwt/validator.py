"""JWT Validator for Sentinel SIEM.

Validates JWT tokens.
"""

from __future__ import annotations

from typing import Any

from jose import jwt, JWTError, ExpiredSignatureError, InvalidTokenError

from app.identity.jwt.claims import JWTClaims
from app.identity.jwt.keys import KeyManager
from app.identity.jwt.algorithms import AlgorithmManager


class JWTValidationError(Exception):
    """JWT validation error."""

    def __init__(self, message: str, code: str = "invalid_token") -> None:
        """Initialize the error.

        Args:
            message: Error message.
            code: Error code.
        """
        self.message = message
        self.code = code
        super().__init__(message)


class JWTValidator:
    """Validates JWT tokens.

    Example:
        validator = JWTValidator(key_manager, config)
        claims = validator.validate_token(token_string)
    """

    def __init__(
        self,
        key_manager: KeyManager,
        config: Any = None,
    ) -> None:
        """Initialize JWT validator.

        Args:
            key_manager: Key manager instance.
            config: JWT configuration.
        """
        self._key_manager = key_manager
        self._config = config or self._default_config()
        self._revoked_tokens: set[str] = set()

    def _default_config(self) -> dict[str, Any]:
        """Get default configuration.

        Returns:
            Default config dictionary.
        """
        return {
            "algorithm": "RS256",
            "issuer": "sentinel-siem",
            "audience": "sentinel-siem-api",
            "verify_exp": True,
            "verify_iat": True,
            "verify_nbf": True,
        }

    def validate_token(
        self,
        token: str,
        token_type: str | None = None,
        options: dict[str, Any] | None = None,
    ) -> JWTClaims:
        """Validate a JWT token.

        Args:
            token: JWT token string.
            token_type: Expected token type (access/refresh).
            options: Validation options override.

        Returns:
            Validated claims.

        Raises:
            JWTValidationError: If token is invalid.
        """
        opts = {**self._config, **(options or {})}

        try:
            # Get unverified header to find key ID
            unverified_header = jwt.get_unverified_header(token)
            kid = unverified_header.get("kid")

            if kid is None:
                raise JWTValidationError(
                    "Token missing key ID",
                    code="missing_kid",
                )

            # Get key pair
            key_pair = self._key_manager.get_key_pair(kid)
            if key_pair is None:
                raise JWTValidationError(
                    "Unknown signing key",
                    code="unknown_key",
                )

            # Decode and verify
            payload = jwt.decode(
                token,
                key_pair.public_key,
                algorithms=[key_pair.algorithm],
                issuer=opts.get("issuer"),
                audience=opts.get("audience"),
                options={
                    "verify_exp": opts.get("verify_exp", True),
                    "verify_iat": opts.get("verify_iat", True),
                    "verify_nbf": opts.get("verify_nbf", True),
                },
            )

            # Check if token is revoked
            jti = payload.get("jti")
            if jti and jti in self._revoked_tokens:
                raise JWTValidationError(
                    "Token has been revoked",
                    code="token_revoked",
                )

            # Parse claims
            claims = JWTClaims.from_dict(payload)

            # Validate token type if specified
            if token_type and claims.token_type != token_type:
                raise JWTValidationError(
                    f"Invalid token type: expected {token_type}",
                    code="invalid_token_type",
                )

            return claims

        except ExpiredSignatureError:
            raise JWTValidationError(
                "Token has expired",
                code="token_expired",
            )
        except InvalidTokenError as e:
            raise JWTValidationError(
                f"Invalid token: {str(e)}",
                code="invalid_token",
            )
        except JWTError as e:
            raise JWTValidationError(
                f"Token validation failed: {str(e)}",
                code="validation_failed",
            )

    def revoke_token(self, jti: str) -> None:
        """Revoke a token by its JTI.

        Args:
            jti: Token JTI to revoke.
        """
        self._revoked_tokens.add(jti)

    def is_token_revoked(self, jti: str) -> bool:
        """Check if a token is revoked.

        Args:
            jti: Token JTI.

        Returns:
            True if revoked.
        """
        return jti in self._revoked_tokens

    def validate_access_token(self, token: str) -> JWTClaims:
        """Validate an access token.

        Args:
            token: Access token string.

        Returns:
            Validated claims.
        """
        return self.validate_token(token, token_type="access")

    def validate_refresh_token(self, token: str) -> JWTClaims:
        """Validate a refresh token.

        Args:
            token: Refresh token string.

        Returns:
            Validated claims.
        """
        return self.validate_token(token, token_type="refresh")
