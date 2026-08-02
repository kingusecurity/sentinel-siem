"""Authentication Schemas for Sentinel SIEM.

Request and response DTOs for authentication.
"""

from __future__ import annotations

from typing import Any
from datetime import datetime

from pydantic import BaseModel, Field, EmailStr


class LoginRequest(BaseModel):
    """Login request schema."""

    email: str = Field(
        description="User email address",
        max_length=255,
    )
    password: str = Field(
        description="User password",
        min_length=1,
        max_length=128,
    )
    device_info: dict[str, Any] | None = Field(
        default=None,
        description="Device information",
    )

    model_config = {"json_schema_extra": {"example": {
        "email": "user@example.com",
        "password": "secure-password-123",
        "device_info": {
            "device_name": "Chrome on macOS",
            "device_type": "web",
        },
    }}}


class TokenResponse(BaseModel):
    """Token pair response."""

    access_token: str = Field(description="JWT access token")
    refresh_token: str = Field(description="Refresh token")
    token_type: str = Field(default="Bearer", description="Token type")
    expires_in: int = Field(description="Access token expiration in seconds")

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "token_type": self.token_type,
            "expires_in": self.expires_in,
        }


class LoginResponse(BaseModel):
    """Login response schema."""

    tokens: TokenResponse = Field(description="Token pair")
    user: UserInfo = Field(description="User information")
    session_id: str | None = Field(default=None, description="Session ID")


class UserInfo(BaseModel):
    """User information in response."""

    id: str = Field(description="User ID")
    email: str = Field(description="Email address")
    full_name: str | None = Field(default=None, description="Full name")
    roles: list[str] = Field(default_factory=list, description="User roles")
    organization_id: str | None = Field(default=None, description="Organization ID")
    license_level: str = Field(default="free", description="License level")

    model_config = {"from_attributes": True}


class RefreshTokenRequest(BaseModel):
    """Refresh token request schema."""

    refresh_token: str = Field(description="Refresh token")

    model_config = {"json_schema_extra": {"example": {
        "refresh_token": "eyJhbGciOiJSUzI1NiIs...",
    }}}


class RefreshTokenResponse(BaseModel):
    """Refresh token response schema."""

    tokens: TokenResponse = Field(description="New token pair")


class LogoutRequest(BaseModel):
    """Logout request schema."""

    session_id: str | None = Field(
        default=None,
        description="Session ID to logout from",
    )
    all_sessions: bool = Field(
        default=False,
        description="Logout from all sessions",
    )


class ChangePasswordRequest(BaseModel):
    """Change password request schema."""

    current_password: str = Field(
        description="Current password",
        min_length=1,
    )
    new_password: str = Field(
        description="New password",
        min_length=8,
        max_length=128,
    )

    model_config = {"json_schema_extra": {"example": {
        "current_password": "old-password-123",
        "new_password": "new-secure-password-456",
    }}}


class ResetPasswordRequest(BaseModel):
    """Reset password request schema."""

    email: str = Field(
        description="User email address",
        max_length=255,
    )

    model_config = {"json_schema_extra": {"example": {
        "email": "user@example.com",
    }}}


class PasswordResetConfirmRequest(BaseModel):
    """Password reset confirmation schema."""

    token: str = Field(description="Reset token")
    new_password: str = Field(
        description="New password",
        min_length=8,
        max_length=128,
    )


class MFASetupResponse(BaseModel):
    """MFA setup response schema."""

    secret: str = Field(description="MFA secret")
    qr_code_url: str = Field(description="QR code URL")
    backup_codes: list[str] = Field(description="Backup codes")


class MFAVerifyRequest(BaseModel):
    """MFA verification schema."""

    code: str = Field(
        description="MFA code",
        min_length=6,
        max_length=6,
    )


class SessionInfo(BaseModel):
    """Session information schema."""

    id: str = Field(description="Session ID")
    device_name: str | None = Field(default=None, description="Device name")
    device_type: str | None = Field(default=None, description="Device type")
    ip_address: str | None = Field(default=None, description="IP address")
    created_at: datetime = Field(description="Creation timestamp")
    last_activity_at: datetime | None = Field(default=None, description="Last activity")
    is_current: bool = Field(default=False, description="Is current session")


class SessionListResponse(BaseModel):
    """Session list response schema."""

    sessions: list[SessionInfo] = Field(description="List of sessions")
    total: int = Field(description="Total sessions")
