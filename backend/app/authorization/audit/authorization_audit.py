"""Authorization Audit Logger for Sentinel SIEM.

Logs authorization decisions for security auditing.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.authorization.engine.decision import AuthorizationDecision
from app.authorization.models.resource import Resource, ResourceAction


logger = structlog.get_logger()


class AuthorizationAuditEntry:
    """Authorization audit log entry."""

    def __init__(
        self,
        *,
        entry_id: UUID | None = None,
        user_id: str,
        resource_type: str,
        resource_id: str | None = None,
        action: str,
        decision: str,
        reason: str | None = None,
        organization_id: str | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
        timestamp: datetime | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Initialize audit entry.

        Args:
            entry_id: Unique entry ID.
            user_id: User who made the request.
            resource_type: Type of resource.
            resource_id: Resource ID.
            action: Requested action.
            decision: Authorization decision (allow/deny).
            reason: Decision reason.
            organization_id: Organization context.
            ip_address: Client IP address.
            user_agent: Client user agent.
            timestamp: Entry timestamp.
            metadata: Additional metadata.
        """
        self.entry_id = entry_id or uuid4()
        self.user_id = user_id
        self.resource_type = resource_type
        self.resource_id = resource_id
        self.action = action
        self.decision = decision
        self.reason = reason
        self.organization_id = organization_id
        self.ip_address = ip_address
        self.user_agent = user_agent
        self.timestamp = timestamp or datetime.now(timezone.utc)
        self.metadata = metadata or {}

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "entry_id": str(self.entry_id),
            "user_id": self.user_id,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "action": self.action,
            "decision": self.decision,
            "reason": self.reason,
            "organization_id": self.organization_id,
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "timestamp": self.timestamp.isoformat(),
            "metadata": self.metadata,
        }


class AuthorizationAudit:
    """Authorization audit logger.

    Logs authorization decisions for security auditing and compliance.

    Example:
        audit = AuthorizationAudit(session)
        await audit.log_decision(user_id, resource, action, decision, context)
    """

    def __init__(self, session: AsyncSession) -> None:
        """Initialize audit logger.

        Args:
            session: Database session.
        """
        self._session = session

    async def log_decision(
        self,
        user_id: str,
        resource: Resource,
        action: ResourceAction,
        decision: AuthorizationDecision,
        context: dict[str, Any] | None = None,
    ) -> AuthorizationAuditEntry:
        """Log an authorization decision.

        Args:
            user_id: User who made the request.
            resource: Target resource.
            action: Requested action.
            decision: Authorization decision.
            context: Additional context (IP, user agent, etc.).

        Returns:
            Created audit entry.
        """
        entry = AuthorizationAuditEntry(
            user_id=user_id,
            resource_type=resource.type,
            resource_id=resource.id,
            action=action.value if hasattr(action, "value") else str(action),
            decision="allow" if decision.is_allowed else "deny",
            reason=decision.reason,
            organization_id=resource.organization_id,
            ip_address=context.get("ip_address") if context else None,
            user_agent=context.get("user_agent") if context else None,
            metadata=context or {},
        )

        # Log to structlog
        log_method = logger.info if decision.is_allowed else logger.warning
        log_method(
            "authorization_decision",
            user_id=user_id,
            resource_type=resource.type,
            resource_id=resource.id,
            action=entry.action,
            decision=entry.decision,
            reason=decision.reason,
        )

        return entry

    async def log_permission_check(
        self,
        user_id: str,
        permission: str,
        allowed: bool,
        context: dict[str, Any] | None = None,
    ) -> AuthorizationAuditEntry:
        """Log a permission check.

        Args:
            user_id: User who made the request.
            permission: Permission checked.
            allowed: Whether allowed.
            context: Additional context.

        Returns:
            Created audit entry.
        """
        entry = AuthorizationAuditEntry(
            user_id=user_id,
            resource_type="permission",
            action=permission,
            decision="allow" if allowed else "deny",
            metadata=context or {},
        )

        log_method = logger.info if allowed else logger.warning
        log_method(
            "permission_check",
            user_id=user_id,
            permission=permission,
            decision=entry.decision,
        )

        return entry

    async def log_role_check(
        self,
        user_id: str,
        role: str,
        allowed: bool,
        organization_id: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> AuthorizationAuditEntry:
        """Log a role check.

        Args:
            user_id: User who made the request.
            role: Role checked.
            allowed: Whether allowed.
            organization_id: Organization context.
            context: Additional context.

        Returns:
            Created audit entry.
        """
        entry = AuthorizationAuditEntry(
            user_id=user_id,
            resource_type="role",
            action=role,
            decision="allow" if allowed else "deny",
            organization_id=organization_id,
            metadata=context or {},
        )

        log_method = logger.info if allowed else logger.warning
        log_method(
            "role_check",
            user_id=user_id,
            role=role,
            decision=entry.decision,
            organization_id=organization_id,
        )

        return entry

    async def get_audit_trail(
        self,
        user_id: str | None = None,
        resource_type: str | None = None,
        organization_id: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
    ) -> list[AuthorizationAuditEntry]:
        """Get audit trail.

        Args:
            user_id: Filter by user ID.
            resource_type: Filter by resource type.
            organization_id: Filter by organization.
            start_time: Filter start time.
            end_time: Filter end time.
            limit: Maximum results.

        Returns:
            List of audit entries.
        """
        # This would query from a database table in production
        # For now, return empty list
        logger.info(
            "audit_trail_query",
            user_id=user_id,
            resource_type=resource_type,
            organization_id=organization_id,
        )
        return []
