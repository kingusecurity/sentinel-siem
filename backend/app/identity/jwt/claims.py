"""JWT Claims for Sentinel SIEM.

JWT claims definitions and token pair structures.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from dataclasses import dataclass, field
from typing import Any


@dataclass
class JWTClaims:
    """JWT claims structure.

    Standard and custom claims for Sentinel SIEM tokens.

    Attributes:
        sub: Subject (user ID).
        iss: Issuer.
        aud: Audience.
        exp: Expiration time.
        iat: Issued at time.
        nbf: Not before time.
        jti: JWT ID.
        sid: Session ID.
        roles: User roles.
        permissions: User permissions.
        organization_id: Organization ID.
        license_level: License tier.
        token_type: Token type (access/refresh).
        version: Token version for invalidation.
    """

    sub: str
    iss: str = "sentinel-siem"
    aud: str = "sentinel-siem-api"
    exp: datetime | None = None
    iat: datetime | None = None
    nbf: datetime | None = None
    jti: str = field(default_factory=lambda: str(uuid.uuid4()))
    sid: str | None = None
    roles: list[str] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)
    organization_id: str | None = None
    license_level: str = "free"
    token_type: str = "access"
    version: int = 1

    def to_dict(self) -> dict[str, Any]:
        """Convert claims to dictionary.

        Returns:
            Claims as dictionary.
        """
        now = datetime.now(timezone.utc)
        data = {
            "sub": self.sub,
            "iss": self.iss,
            "aud": self.aud,
            "jti": self.jti,
            "sid": self.sid,
            "roles": self.roles,
            "permissions": self.permissions,
            "organization_id": self.organization_id,
            "license_level": self.license_level,
            "token_type": self.token_type,
            "version": self.version,
        }

        # Add timestamps
        if self.exp:
            data["exp"] = int(self.exp.timestamp())
        if self.iat:
            data["iat"] = int(self.iat.timestamp())
        else:
            data["iat"] = int(now.timestamp())
            self.iat = now

        if self.nbf:
            data["nbf"] = int(self.nbf.timestamp())
        else:
            data["nbf"] = int(now.timestamp())
            self.nbf = now

        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> JWTClaims:
        """Create claims from dictionary.

        Args:
            data: JWT payload dictionary.

        Returns:
            JWTClaims instance.
        """
        def parse_datetime(value: Any) -> datetime | None:
            if value is None:
                return None
            if isinstance(value, datetime):
                return value
            if isinstance(value, (int, float)):
                return datetime.fromtimestamp(value, tz=timezone.utc)
            return None

        return cls(
            sub=data.get("sub", ""),
            iss=data.get("iss", "sentinel-siem"),
            aud=data.get("aud", "sentinel-siem-api"),
            exp=parse_datetime(data.get("exp")),
            iat=parse_datetime(data.get("iat")),
            nbf=parse_datetime(data.get("nbf")),
            jti=data.get("jti", str(uuid.uuid4())),
            sid=data.get("sid"),
            roles=data.get("roles", []),
            permissions=data.get("permissions", []),
            organization_id=data.get("organization_id"),
            license_level=data.get("license_level", "free"),
            token_type=data.get("token_type", "access"),
            version=data.get("version", 1),
        )

    @property
    def is_expired(self) -> bool:
        """Check if token is expired."""
        if self.exp is None:
            return False
        return datetime.now(timezone.utc) > self.exp

    @property
    def is_valid_time(self) -> bool:
        """Check if token is valid based on time."""
        now = datetime.now(timezone.utc)
        if self.nbf and now < self.nbf:
            return False
        if self.exp and now > self.exp:
            return False
        return True

    def has_permission(self, permission: str) -> bool:
        """Check if token has a specific permission.

        Args:
            permission: Permission to check.

        Returns:
            True if permission is present.
        """
        return permission in self.permissions

    def has_role(self, role: str) -> bool:
        """Check if token has a specific role.

        Args:
            role: Role to check.

        Returns:
            True if role is present.
        """
        return role in self.roles


@dataclass
class TokenPair:
    """Access and Refresh token pair.

    Attributes:
        access_token: JWT access token.
        refresh_token: Refresh token value.
        token_type: Token type (Bearer).
        expires_in: Access token expiration in seconds.
        access_claims: Access token claims.
    """

    access_token: str
    refresh_token: str
    token_type: str = "Bearer"
    expires_in: int = 3600
    access_claims: JWTClaims | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for API response.

        Returns:
            Token pair as dictionary.
        """
        return {
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "token_type": self.token_type,
            "expires_in": self.expires_in,
        }
