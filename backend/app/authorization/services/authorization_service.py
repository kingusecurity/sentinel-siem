"""Authorization Service for Sentinel SIEM.

Main authorization service for access control decisions.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog

from app.authorization.engine.evaluator import PolicyEvaluator
from app.authorization.engine.resolver import PermissionResolver
from app.authorization.engine.decision import AuthorizationDecision, Decision
from app.authorization.models.resource import (
    Resource,
    ResourceAction,
    AuthorizationContext,
)
from app.authorization.audit.authorization_audit import AuthorizationAudit

logger = structlog.get_logger()


class AuthorizationError(Exception):
    """Authorization error."""

    def __init__(self, message: str, code: str = "authorization_error") -> None:
        """Initialize the error.

        Args:
            message: Error message.
            code: Error code.
        """
        self.message = message
        self.code = code
        super().__init__(message)


class AuthorizationService:
    """Main authorization service.

    Provides authorization decisions for resources and actions.

    Example:
        authz = AuthorizationService(resolver, evaluator, audit)
        decision = await authz.authorize(
            user_id=user_id,
            resource=resource,
            action=ResourceAction.READ,
        )
        if not decision.is_allowed:
            raise AuthorizationError("Access denied")
    """

    def __init__(
        self,
        resolver: PermissionResolver,
        evaluator: PolicyEvaluator,
        audit_logger: AuthorizationAudit | None = None,
        cache: Any = None,
    ) -> None:
        """Initialize authorization service.

        Args:
            resolver: Permission resolver.
            evaluator: Policy evaluator.
            audit_logger: Audit logger.
            cache: Permission cache.
        """
        self._resolver = resolver
        self._evaluator = evaluator
        self._audit = audit_logger
        self._cache = cache

    async def authorize(
        self,
        user_id: str,
        resource: Resource,
        action: ResourceAction,
        context: dict[str, Any] | None = None,
    ) -> AuthorizationDecision:
        """Authorize access to a resource.

        Args:
            user_id: User ID.
            resource: Target resource.
            action: Requested action.
            context: Additional context.

        Returns:
            Authorization decision.
        """
        # Build authorization context
        auth_context = await self._build_context(user_id, resource, action, context)

        # Check cache first
        if self._cache:
            cached = await self._cache.get_decision(auth_context)
            if cached:
                return cached

        # Resolve user permissions
        permissions = await self._resolver.resolve_permissions(auth_context)

        # Evaluate policies
        decision = await self._evaluator.evaluate(auth_context, permissions)

        # Cache decision
        if self._cache:
            await self._cache.set_decision(auth_context, decision)

        # Audit log
        if self._audit:
            await self._audit.log_decision(
                user_id=user_id,
                resource=resource,
                action=action,
                decision=decision,
                context=context,
            )

        return decision

    async def check_permission(
        self,
        user_id: str,
        permission: str,
        resource: Resource | None = None,
        context: dict[str, Any] | None = None,
    ) -> bool:
        """Check if user has a specific permission.

        Args:
            user_id: User ID.
            permission: Permission string (e.g., "assessment:read").
            resource: Optional resource for resource-specific check.
            context: Additional context.

        Returns:
            True if permission is granted.
        """
        # Parse permission
        parts = permission.split(":")
        if len(parts) != 2:
            return False

        resource_type, action_str = parts
        try:
            action = ResourceAction(action_str)
        except ValueError:
            return False

        if resource is None:
            resource = Resource(type=resource_type)

        decision = await self.authorize(user_id, resource, action, context)
        return decision.is_allowed

    async def check_role(
        self,
        user_id: str,
        role: str,
        organization_id: str | None = None,
    ) -> bool:
        """Check if user has a specific role.

        Args:
            user_id: User ID.
            role: Role name.
            organization_id: Optional organization scope.

        Returns:
            True if user has the role.
        """
        roles = await self._resolver.resolve_roles(user_id, organization_id)
        return role in roles

    async def get_user_permissions(
        self,
        user_id: str,
        organization_id: str | None = None,
    ) -> list[str]:
        """Get all permissions for a user.

        Args:
            user_id: User ID.
            organization_id: Optional organization scope.

        Returns:
            List of permission strings.
        """
        return await self._resolver.resolve_all_permissions(user_id, organization_id)

    async def get_user_roles(
        self,
        user_id: str,
        organization_id: str | None = None,
    ) -> list[str]:
        """Get all roles for a user.

        Args:
            user_id: User ID.
            organization_id: Optional organization scope.

        Returns:
            List of role names.
        """
        return await self._resolver.resolve_roles(user_id, organization_id)

    async def _build_context(
        self,
        user_id: str,
        resource: Resource,
        action: ResourceAction,
        additional: dict[str, Any] | None = None,
    ) -> AuthorizationContext:
        """Build authorization context.

        Args:
            user_id: User ID.
            resource: Target resource.
            action: Requested action.
            additional: Additional context.

        Returns:
            Authorization context.
        """
        # Get user's roles and permissions
        roles = await self._resolver.resolve_roles(user_id, resource.organization_id)
        permissions = await self._resolver.resolve_all_permissions(user_id, resource.organization_id)

        return AuthorizationContext(
            user_id=user_id,
            roles=roles,
            permissions=permissions,
            resource=resource,
            action=action,
            organization_id=resource.organization_id,
            additional=additional or {},
        )
