"""Audit logging foundation for Sentinel SIEM.

Provides infrastructure for compliance-relevant event logging.
Audit logs are immutable, structured, and always emitted
regardless of log level filtering.

Design principles:
- Audit events are structured and typed
- Audit logs are always emitted (never filtered)
- Audit failures are critical and raise AuditError
- Audit events follow a standard schema
- Custom audit event types can be registered

Usage:
    from app.core.logging.audit import AuditLogger, AuditEvent

    logger = AuditLogger(service_name="sentinel-siem")

    # Log an audit event
    logger.log_event(
        AuditEvent(
            action="user.login",
            resource="user/123",
            outcome="success",
            actor="user@example.com",
        )
    )

    # Or use the convenience methods
    logger.user_login(user_id="user-123", outcome="success")
    logger.permission_change(user_id="user-123", permission="admin.grant")
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from app.core.logging.constants import AUDIT
from app.core.logging.context import get_context
from app.core.logging.exceptions import AuditError


class AuditOutcome(str, Enum):
    """Standard audit event outcomes."""

    SUCCESS = "success"
    FAILURE = "failure"
    DENIED = "denied"
    ERROR = "error"
    UNKNOWN = "unknown"


class AuditSeverity(str, Enum):
    """Audit event severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class AuditEvent:
    """Structured audit event.

    All audit events follow this schema for consistency
    and compliance.

    Attributes:
        action: The action performed (e.g., "user.login").
        resource: The resource affected (e.g., "user/123").
        outcome: The action outcome.
        actor: Who performed the action.
        severity: Event severity.
        timestamp: When the event occurred.
        details: Additional event details.
        source_ip: IP address of the actor.
        user_agent: User agent string.
        correlation_id: Request correlation ID.
        request_id: Unique request identifier.
    """

    action: str
    resource: str = ""
    outcome: AuditOutcome = AuditOutcome.UNKNOWN
    actor: str = ""
    severity: AuditSeverity = AuditSeverity.MEDIUM
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    details: dict[str, Any] = field(default_factory=dict)
    source_ip: str | None = None
    user_agent: str | None = None
    correlation_id: str | None = None
    request_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for logging."""
        result: dict[str, Any] = {
            "audit_action": self.action,
            "audit_resource": self.resource,
            "audit_outcome": self.outcome.value,
            "audit_actor": self.actor,
            "audit_severity": self.severity.value,
            "audit_timestamp": self.timestamp,
        }

        # Optional fields
        if self.details:
            result["audit_details"] = self.details
        if self.source_ip:
            result["audit_source_ip"] = self.source_ip
        if self.user_agent:
            result["audit_user_agent"] = self.user_agent
        if self.correlation_id:
            result["correlation_id"] = self.correlation_id
        if self.request_id:
            result["request_id"] = self.request_id

        return result


class AuditLogger:
    """Dedicated audit event logger.

    Provides methods for logging compliance-relevant events.
    All audit events are emitted at the AUDIT level (25) and
    are never filtered by standard log level configuration.

    Audit log failures raise AuditError to ensure they are
    not silently swallowed.

    Example:
        logger = AuditLogger(service_name="sentinel-siem")
        logger.log_event(AuditEvent(
            action="user.login",
            resource="user/123",
            outcome=AuditOutcome.SUCCESS,
            actor="user@example.com",
        ))
    """

    def __init__(self, service_name: str = "sentinel-siem") -> None:
        """Initialize the audit logger.

        Args:
            service_name: The service name for audit events.
        """
        self._service_name = service_name
        self._logger = logging.getLogger("sentinel.audit")
        self._logger.propagate = False

    def log_event(self, event: AuditEvent) -> None:
        """Log an audit event.

        Args:
            event: The audit event to log.

        Raises:
            AuditError: If the event cannot be logged.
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
        if ctx.user_id and "audit_actor" not in log_data:
            log_data["audit_actor"] = ctx.user_id
        if ctx.tenant_id:
            log_data["tenant_id"] = ctx.tenant_id

        try:
            self._logger.log(
                AUDIT,
                "audit_event",
                extra=log_data,
            )
        except Exception as e:
            raise AuditError(
                f"Failed to log audit event: {e}",
                audit_action=event.action,
            ) from e

    def user_login(
        self,
        user_id: str,
        outcome: AuditOutcome = AuditOutcome.SUCCESS,
        source_ip: str | None = None,
        **details: Any,
    ) -> None:
        """Log a user login event.

        Args:
            user_id: The user ID.
            outcome: Login outcome.
            source_ip: Source IP address.
            **details: Additional details.
        """
        self.log_event(AuditEvent(
            action="user.login",
            resource=f"user/{user_id}",
            outcome=outcome,
            actor=user_id,
            severity=AuditSeverity.MEDIUM,
            source_ip=source_ip,
            details=details,
        ))

    def user_logout(
        self,
        user_id: str,
        **details: Any,
    ) -> None:
        """Log a user logout event.

        Args:
            user_id: The user ID.
            **details: Additional details.
        """
        self.log_event(AuditEvent(
            action="user.logout",
            resource=f"user/{user_id}",
            outcome=AuditOutcome.SUCCESS,
            actor=user_id,
            severity=AuditSeverity.LOW,
            details=details,
        ))

    def permission_change(
        self,
        user_id: str,
        permission: str,
        granted: bool = True,
        changed_by: str = "",
        **details: Any,
    ) -> None:
        """Log a permission change event.

        Args:
            user_id: The user affected.
            permission: The permission changed.
            granted: Whether the permission was granted.
            changed_by: Who made the change.
            **details: Additional details.
        """
        action = "permission.grant" if granted else "permission.revoke"
        self.log_event(AuditEvent(
            action=action,
            resource=f"user/{user_id}/permission/{permission}",
            outcome=AuditOutcome.SUCCESS,
            actor=changed_by or user_id,
            severity=AuditSeverity.HIGH,
            details={"permission": permission, "granted": granted, **details},
        ))

    def configuration_change(
        self,
        resource: str,
        changed_by: str,
        changes: dict[str, Any] | None = None,
        **details: Any,
    ) -> None:
        """Log a configuration change event.

        Args:
            resource: The configuration resource changed.
            changed_by: Who made the change.
            changes: Description of changes made.
            **details: Additional details.
        """
        self.log_event(AuditEvent(
            action="config.update",
            resource=resource,
            outcome=AuditOutcome.SUCCESS,
            actor=changed_by,
            severity=AuditSeverity.HIGH,
            details={"changes": changes or {}, **details},
        ))

    def data_access(
        self,
        resource: str,
        actor: str,
        access_type: str = "read",
        **details: Any,
    ) -> None:
        """Log a data access event.

        Args:
            resource: The resource accessed.
            actor: Who accessed it.
            access_type: Type of access (read, write, delete).
            **details: Additional details.
        """
        self.log_event(AuditEvent(
            action=f"data.{access_type}",
            resource=resource,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            severity=AuditSeverity.MEDIUM,
            details=details,
        ))

    def assessment_created(
        self,
        assessment_id: str,
        created_by: str,
        **details: Any,
    ) -> None:
        """Log an assessment creation event.

        Args:
            assessment_id: The assessment ID.
            created_by: Who created it.
            **details: Additional details.
        """
        self.log_event(AuditEvent(
            action="assessment.create",
            resource=f"assessment/{assessment_id}",
            outcome=AuditOutcome.SUCCESS,
            actor=created_by,
            severity=AuditSeverity.MEDIUM,
            details=details,
        ))

    def assessment_deleted(
        self,
        assessment_id: str,
        deleted_by: str,
        **details: Any,
    ) -> None:
        """Log an assessment deletion event.

        Args:
            assessment_id: The assessment ID.
            deleted_by: Who deleted it.
            **details: Additional details.
        """
        self.log_event(AuditEvent(
            action="assessment.delete",
            resource=f"assessment/{assessment_id}",
            outcome=AuditOutcome.SUCCESS,
            actor=deleted_by,
            severity=AuditSeverity.HIGH,
            details=details,
        ))

    def report_exported(
        self,
        report_id: str,
        exported_by: str,
        format: str = "pdf",
        **details: Any,
    ) -> None:
        """Log a report export event.

        Args:
            report_id: The report ID.
            exported_by: Who exported it.
            format: Export format (pdf, csv, etc.).
            **details: Additional details.
        """
        self.log_event(AuditEvent(
            action="report.export",
            resource=f"report/{report_id}",
            outcome=AuditOutcome.SUCCESS,
            actor=exported_by,
            severity=AuditSeverity.MEDIUM,
            details={"format": format, **details},
        ))

    def plugin_installed(
        self,
        plugin_id: str,
        installed_by: str,
        version: str = "",
        **details: Any,
    ) -> None:
        """Log a plugin installation event.

        Args:
            plugin_id: The plugin ID.
            installed_by: Who installed it.
            version: Plugin version.
            **details: Additional details.
        """
        self.log_event(AuditEvent(
            action="plugin.install",
            resource=f"plugin/{plugin_id}",
            outcome=AuditOutcome.SUCCESS,
            actor=installed_by,
            severity=AuditSeverity.MEDIUM,
            details={"version": version, **details},
        ))
