"""Security event logging foundation for Sentinel SIEM.

Provides infrastructure for security-relevant event logging.
Security events are always emitted regardless of log level
filtering and follow a standardized schema.

Design principles:
- Security events are structured and typed
- Security logs are always emitted (never filtered)
- Security logging failures raise SecurityLoggingError
- Security events follow a standard schema
- Custom security event types can be registered
- No detection logic — only logging interfaces

Usage:
    from app.core.logging.security import SecurityLogger, SecurityEvent

    logger = SecurityLogger(service_name="sentinel-siem")

    # Log a security event
    logger.log_event(SecurityEvent(
        event_type="auth.failure",
        source_ip="192.168.1.100",
        severity="high",
        details={"reason": "invalid_password"},
    ))

    # Or use convenience methods
    logger.auth_failure(source_ip="192.168.1.100", username="admin")
    logger.rate_limit_exceeded(source_ip="10.0.0.1")
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from app.core.logging.constants import SECURITY
from app.core.logging.context import get_context
from app.core.logging.exceptions import SecurityLoggingError


class SecuritySeverity(str, Enum):
    """Security event severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SecurityEventType(str, Enum):
    """Standard security event types."""

    # Authentication events
    AUTH_FAILURE = "auth.failure"
    AUTH_SUCCESS = "auth.success"
    AUTH_LOCKOUT = "auth.lockout"
    AUTH_MFA_FAILURE = "auth.mfa.failure"
    AUTH_TOKEN_INVALID = "auth.token.invalid"
    AUTH_TOKEN_EXPIRED = "auth.token.expired"
    AUTH_PASSWORD_CHANGED = "auth.password.changed"
    AUTH_PASSWORD_RESET = "auth.password.reset"

    # Authorization events
    AUTHZ_FAILURE = "authz.failure"
    AUTHZ_ESCALATION = "authz.escalation"

    # Rate limiting
    RATE_LIMIT_EXCEEDED = "rate_limit.exceeded"

    # Suspicious activity
    SUSPICIOUS_REQUEST = "suspicious.request"
    SUSPICIOUS_PATTERN = "suspicious.pattern"
    BRUTE_FORCE_ATTEMPT = "brute_force.attempt"

    # Configuration
    CONFIG_VIOLATION = "config.violation"
    CONFIG_UNAUTHORIZED_CHANGE = "config.unauthorized_change"

    # Data
    DATA_EXFILTRATION_SUSPECTED = "data.exfiltration_suspected"
    UNAUTHORIZED_ACCESS = "data.unauthorized_access"

    # System
    SYSTEM_INTEGRITY_VIOLATION = "system.integrity_violation"
    SYSTEM_TAMPERING = "system.tampering"


@dataclass(frozen=True)
class SecurityEvent:
    """Structured security event.

    All security events follow this schema for consistency
    and correlation with security tools.

    Attributes:
        event_type: The security event type.
        severity: Event severity.
        source_ip: Source IP address of the event.
        timestamp: When the event occurred.
        details: Additional event details.
        user_id: Associated user ID (if known).
        user_agent: User agent string.
        correlation_id: Request correlation ID.
        request_id: Unique request identifier.
    """

    event_type: str
    severity: SecuritySeverity = SecuritySeverity.MEDIUM
    source_ip: str | None = None
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    details: dict[str, Any] = field(default_factory=dict)
    user_id: str | None = None
    user_agent: str | None = None
    correlation_id: str | None = None
    request_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for logging."""
        result: dict[str, Any] = {
            "security_event": self.event_type,
            "security_severity": self.severity.value,
            "security_timestamp": self.timestamp,
        }

        # Optional fields
        if self.source_ip:
            result["security_source_ip"] = self.source_ip
        if self.details:
            result["security_details"] = self.details
        if self.user_id:
            result["user_id"] = self.user_id
        if self.user_agent:
            result["security_user_agent"] = self.user_agent
        if self.correlation_id:
            result["correlation_id"] = self.correlation_id
        if self.request_id:
            result["request_id"] = self.request_id

        return result


class SecurityLogger:
    """Dedicated security event logger.

    Provides methods for logging security-relevant events.
    All security events are emitted at the SECURITY level (35) and
    are never filtered by standard log level configuration.

    Security logging failures raise SecurityLoggingError to ensure
    they are not silently swallowed.

    Example:
        logger = SecurityLogger(service_name="sentinel-siem")
        logger.log_event(SecurityEvent(
            event_type=SecurityEventType.AUTH_FAILURE,
            source_ip="192.168.1.100",
            severity=SecuritySeverity.HIGH,
        ))
    """

    def __init__(self, service_name: str = "sentinel-siem") -> None:
        """Initialize the security logger.

        Args:
            service_name: The service name for security events.
        """
        self._service_name = service_name
        self._logger = logging.getLogger("sentinel.security")
        self._logger.propagate = False

    def log_event(self, event: SecurityEvent) -> None:
        """Log a security event.

        Args:
            event: The security event to log.

        Raises:
            SecurityLoggingError: If the event cannot be logged.
        """
        ctx = get_context()

        # Merge event data with context
        log_data = event.to_dict()
        log_data["service_name"] = self._service_name

        # Add context if not already present
        if "correlation_id" not in log_data and ctx.correlation_id:
            log_data["correlation_id"] = ctx.correlation_id
        if "request_id" not in log_data and ctx.request_id:
            log_data["request_id"] = ctx.request_id
        if ctx.user_id and "user_id" not in log_data:
            log_data["user_id"] = ctx.user_id
        if ctx.tenant_id:
            log_data["tenant_id"] = ctx.tenant_id

        try:
            self._logger.log(
                SECURITY,
                "security_event",
                extra=log_data,
            )
        except Exception as e:
            raise SecurityLoggingError(
                f"Failed to log security event: {e}",
                security_event=event.event_type,
            ) from e

    def auth_failure(
        self,
        source_ip: str,
        username: str = "",
        reason: str = "invalid_credentials",
        **details: Any,
    ) -> None:
        """Log an authentication failure.

        Args:
            source_ip: Source IP address.
            username: Attempted username.
            reason: Failure reason.
            **details: Additional details.
        """
        self.log_event(SecurityEvent(
            event_type=SecurityEventType.AUTH_FAILURE,
            severity=SecuritySeverity.HIGH,
            source_ip=source_ip,
            details={"username": username, "reason": reason, **details},
        ))

    def auth_success(
        self,
        source_ip: str,
        user_id: str,
        **details: Any,
    ) -> None:
        """Log an authentication success.

        Args:
            source_ip: Source IP address.
            user_id: Authenticated user ID.
            **details: Additional details.
        """
        self.log_event(SecurityEvent(
            event_type=SecurityEventType.AUTH_SUCCESS,
            severity=SecuritySeverity.LOW,
            source_ip=source_ip,
            user_id=user_id,
            details=details,
        ))

    def auth_lockout(
        self,
        source_ip: str,
        username: str,
        **details: Any,
    ) -> None:
        """Log an account lockout event.

        Args:
            source_ip: Source IP address.
            username: Locked username.
            **details: Additional details.
        """
        self.log_event(SecurityEvent(
            event_type=SecurityEventType.AUTH_LOCKOUT,
            severity=SecuritySeverity.HIGH,
            source_ip=source_ip,
            details={"username": username, **details},
        ))

    def mfa_failure(
        self,
        source_ip: str,
        user_id: str,
        reason: str = "invalid_code",
        **details: Any,
    ) -> None:
        """Log a multi-factor authentication failure.

        Args:
            source_ip: Source IP address.
            user_id: User ID.
            reason: Failure reason.
            **details: Additional details.
        """
        self.log_event(SecurityEvent(
            event_type=SecurityEventType.AUTH_MFA_FAILURE,
            severity=SecuritySeverity.HIGH,
            source_ip=source_ip,
            user_id=user_id,
            details={"reason": reason, **details},
        ))

    def token_invalid(
        self,
        source_ip: str,
        token_type: str = "access",
        reason: str = "invalid_signature",
        **details: Any,
    ) -> None:
        """Log an invalid token event.

        Args:
            source_ip: Source IP address.
            token_type: Type of token (access, refresh).
            reason: Failure reason.
            **details: Additional details.
        """
        self.log_event(SecurityEvent(
            event_type=SecurityEventType.AUTH_TOKEN_INVALID,
            severity=SecuritySeverity.HIGH,
            source_ip=source_ip,
            details={"token_type": token_type, "reason": reason, **details},
        ))

    def rate_limit_exceeded(
        self,
        source_ip: str,
        endpoint: str = "",
        limit: str = "",
        **details: Any,
    ) -> None:
        """Log a rate limit exceeded event.

        Args:
            source_ip: Source IP address.
            endpoint: The rate-limited endpoint.
            limit: The rate limit that was exceeded.
            **details: Additional details.
        """
        self.log_event(SecurityEvent(
            event_type=SecurityEventType.RATE_LIMIT_EXCEEDED,
            severity=SecuritySeverity.MEDIUM,
            source_ip=source_ip,
            details={"endpoint": endpoint, "limit": limit, **details},
        ))

    def suspicious_request(
        self,
        source_ip: str,
        path: str = "",
        reason: str = "",
        **details: Any,
    ) -> None:
        """Log a suspicious request event.

        Args:
            source_ip: Source IP address.
            path: Request path.
            reason: Why the request is suspicious.
            **details: Additional details.
        """
        self.log_event(SecurityEvent(
            event_type=SecurityEventType.SUSPICIOUS_REQUEST,
            severity=SecuritySeverity.HIGH,
            source_ip=source_ip,
            details={"path": path, "reason": reason, **details},
        ))

    def brute_force_attempt(
        self,
        source_ip: str,
        username: str,
        attempt_count: int,
        **details: Any,
    ) -> None:
        """Log a brute force attempt.

        Args:
            source_ip: Source IP address.
            username: Targeted username.
            attempt_count: Number of attempts.
            **details: Additional details.
        """
        self.log_event(SecurityEvent(
            event_type=SecurityEventType.BRUTE_FORCE_ATTEMPT,
            severity=SecuritySeverity.CRITICAL,
            source_ip=source_ip,
            details={
                "username": username,
                "attempt_count": attempt_count,
                **details,
            },
        ))

    def authz_failure(
        self,
        source_ip: str,
        user_id: str,
        resource: str,
        permission: str,
        **details: Any,
    ) -> None:
        """Log an authorization failure.

        Args:
            source_ip: Source IP address.
            user_id: User ID.
            resource: The resource accessed.
            permission: Required permission.
            **details: Additional details.
        """
        self.log_event(SecurityEvent(
            event_type=SecurityEventType.AUTHZ_FAILURE,
            severity=SecuritySeverity.HIGH,
            source_ip=source_ip,
            user_id=user_id,
            details={"resource": resource, "permission": permission, **details},
        ))

    def config_violation(
        self,
        source_ip: str,
        setting: str,
        expected: str,
        actual: str,
        **details: Any,
    ) -> None:
        """Log a configuration violation.

        Args:
            source_ip: Source IP address.
            setting: The setting that violated policy.
            expected: Expected value.
            actual: Actual value.
            **details: Additional details.
        """
        self.log_event(SecurityEvent(
            event_type=SecurityEventType.CONFIG_VIOLATION,
            severity=SecuritySeverity.HIGH,
            source_ip=source_ip,
            details={
                "setting": setting,
                "expected": expected,
                "actual": actual,
                **details,
            },
        ))

    def unauthorized_access(
        self,
        source_ip: str,
        resource: str,
        user_id: str = "",
        **details: Any,
    ) -> None:
        """Log an unauthorized access attempt.

        Args:
            source_ip: Source IP address.
            resource: The resource accessed.
            user_id: User ID (if known).
            **details: Additional details.
        """
        self.log_event(SecurityEvent(
            event_type=SecurityEventType.UNAUTHORIZED_ACCESS,
            severity=SecuritySeverity.CRITICAL,
            source_ip=source_ip,
            user_id=user_id,
            details={"resource": resource, **details},
        ))

    def system_tampering(
        self,
        source_ip: str,
        component: str,
        reason: str = "",
        **details: Any,
    ) -> None:
        """Log a system tampering event.

        Args:
            source_ip: Source IP address.
            component: The component tampered with.
            reason: Description of tampering.
            **details: Additional details.
        """
        self.log_event(SecurityEvent(
            event_type=SecurityEventType.SYSTEM_TAMPERING,
            severity=SecuritySeverity.CRITICAL,
            source_ip=source_ip,
            details={"component": component, "reason": reason, **details},
        ))
