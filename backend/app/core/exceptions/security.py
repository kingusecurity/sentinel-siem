"""Security exceptions for Sentinel SIEM.

Exceptions representing security-related errors. These are raised
by authentication, authorization, and security systems. Security
exceptions are always logged at CRITICAL level.
"""

from __future__ import annotations

from typing import Any

from app.core.exceptions.base import ErrorContext, SentinelException
from app.core.exceptions.codes import AuthErrors, SecurityErrors
from app.core.exceptions.constants import Category, Severity


class SecurityException(SentinelException):
    """Base class for all security exceptions.

    Security exceptions are always logged at high severity
    and may trigger security alerts.
    """

    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            user_message=user_message,
            severity=Severity.HIGH,
            category=Category.SECURITY,
            context=context,
            cause=cause,
            **kwargs,
        )


# ── Authentication Exceptions ────────────────────────────

class AuthenticationException(SecurityException):
    """Base class for authentication exceptions."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            user_message=user_message,
            category=Category.AUTHENTICATION,
            context=context,
            cause=cause,
            **kwargs,
        )


class AuthenticationRequiredError(AuthenticationException):
    """Raised when authentication is required but not provided."""

    def __init__(
        self,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            "Authentication required",
            error_code=AuthErrors.REQUIRED.code,
            user_message=user_message or "Please log in to continue.",
            context=context,
            http_status=401,
            **kwargs,
        )


class InvalidCredentialsError(AuthenticationException):
    """Raised when invalid credentials are provided."""

    def __init__(
        self,
        username: str = "",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._username = username
        super().__init__(
            f"Invalid credentials for user '{username}'" if username else "Invalid credentials",
            error_code=AuthErrors.INVALID_CREDENTIALS.code,
            user_message=user_message or "Invalid username or password.",
            context=context,
            http_status=401,
            **kwargs,
        )

    @property
    def username(self) -> str:
        return self._username


class TokenExpiredError(AuthenticationException):
    """Raised when an authentication token has expired."""

    def __init__(
        self,
        token_type: str = "access",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._token_type = token_type
        super().__init__(
            f"{token_type.title()} token expired",
            error_code=AuthErrors.TOKEN_EXPIRED.code,
            user_message=user_message or "Your session has expired. Please log in again.",
            context=context,
            retryable=True,
            http_status=401,
            **kwargs,
        )

    @property
    def token_type(self) -> str:
        return self._token_type


class TokenInvalidError(AuthenticationException):
    """Raised when an authentication token is invalid."""

    def __init__(
        self,
        reason: str = "",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._reason = reason
        message = "Invalid token"
        if reason:
            message += f": {reason}"
        super().__init__(
            message,
            error_code=AuthErrors.TOKEN_INVALID.code,
            user_message=user_message or "Invalid authentication token.",
            context=context,
            http_status=401,
            **kwargs,
        )


class AccountLockedError(AuthenticationException):
    """Raised when an account is locked."""

    def __init__(
        self,
        username: str,
        lockout_duration_minutes: int | None = None,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._username = username
        self._lockout_duration = lockout_duration_minutes
        message = f"Account '{username}' is locked"
        if lockout_duration_minutes:
            message += f" for {lockout_duration_minutes} minutes"
        super().__init__(
            message,
            error_code=AuthErrors.ACCOUNT_LOCKED.code,
            user_message=user_message or "Account is locked. Please try again later.",
            severity=Severity.HIGH,
            context=context,
            http_status=401,
            **kwargs,
        )

    @property
    def username(self) -> str:
        return self._username

    @property
    def lockout_duration_minutes(self) -> int | None:
        return self._lockout_duration


class MFARequiredError(AuthenticationException):
    """Raised when multi-factor authentication is required."""

    def __init__(
        self,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            "Multi-factor authentication required",
            error_code=AuthErrors.MFA_REQUIRED.code,
            user_message=user_message or "Please complete multi-factor authentication.",
            context=context,
            http_status=401,
            **kwargs,
        )


class MFAInvalidError(AuthenticationException):
    """Raised when an MFA code is invalid."""

    def __init__(
        self,
        reason: str = "",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        message = "Invalid MFA code"
        if reason:
            message += f": {reason}"
        super().__init__(
            message,
            error_code=AuthErrors.MFA_INVALID.code,
            user_message=user_message or "Invalid verification code.",
            context=context,
            retryable=True,
            http_status=401,
            **kwargs,
        )


# ── Authorization Exceptions ─────────────────────────────

class AuthorizationException(SecurityException):
    """Base class for authorization exceptions."""

    def __init__(
        self,
        message: str,
        *,
        permission: str | None = None,
        resource: str | None = None,
        error_code: str | None = None,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._permission = permission
        self._resource = resource
        super().__init__(
            message,
            error_code=error_code,
            user_message=user_message,
            category=Category.AUTHORIZATION,
            context=context,
            **kwargs,
        )

    @property
    def permission(self) -> str | None:
        return self._permission

    @property
    def resource(self) -> str | None:
        return self._resource


class PermissionDeniedError(AuthorizationException):
    """Raised when a permission is denied."""

    def __init__(
        self,
        permission: str,
        resource: str = "",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        message = f"Permission denied: {permission}"
        if resource:
            message += f" on {resource}"
        super().__init__(
            message,
            permission=permission,
            resource=resource,
            error_code=SecurityErrors.PERMISSION_DENIED.code,
            user_message=user_message or "You do not have permission to perform this action.",
            context=context,
            http_status=403,
            **kwargs,
        )


class RoleInsufficientError(AuthorizationException):
    """Raised when a user's role is insufficient for an operation."""

    def __init__(
        self,
        required_role: str,
        current_role: str = "",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._required_role = required_role
        self._current_role = current_role
        super().__init__(
            f"Insufficient role: requires '{required_role}'",
            permission=required_role,
            error_code=SecurityErrors.PERMISSION_DENIED.code,
            user_message=user_message or "Your role does not have sufficient privileges.",
            context=context,
            http_status=403,
            **kwargs,
        )

    @property
    def required_role(self) -> str:
        return self._required_role

    @property
    def current_role(self) -> str:
        return self._current_role


class TokenRevokedError(AuthenticationException):
    """Raised when a token has been revoked."""

    def __init__(
        self,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            "Token has been revoked",
            error_code=SecurityErrors.TOKEN_REVOKED.code,
            user_message=user_message or "Your session has been terminated.",
            context=context,
            http_status=401,
            **kwargs,
        )


class SuspiciousActivityError(SecurityException):
    """Raised when suspicious activity is detected."""

    def __init__(
        self,
        activity: str,
        source_ip: str = "",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._activity = activity
        self._source_ip = source_ip
        super().__init__(
            f"Suspicious activity: {activity}",
            error_code=SecurityErrors.SUSPICIOUS_ACTIVITY.code,
            user_message=user_message or "Suspicious activity detected. Access denied.",
            severity=Severity.CRITICAL,
            context=context,
            http_status=403,
            **kwargs,
        )

    @property
    def source_ip(self) -> str:
        return self._source_ip

    def to_dict(self) -> dict[str, Any]:
        result = super().to_dict()
        result["error"]["security"] = {
            "activity": self._activity,
            "source_ip": self._source_ip,
        }
        return result
