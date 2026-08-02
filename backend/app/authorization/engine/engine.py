"""Authorization Engine for Sentinel SIEM.

Main authorization engine that coordinates evaluation.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.authorization.engine.evaluator import PolicyEvaluator
from app.authorization.engine.resolver import PermissionResolver
from app.authorization.engine.decision import AuthorizationDecision
from app.authorization.engine.cache import PermissionCache
from app.authorization.models.resource import Resource, ResourceAction, AuthorizationContext

logger = structlog.get_logger()


class AuthorizationEngine:
    """Main authorization engine.

    Coordinates policy evaluation and permission resolution.

    Example:
        engine = AuthorizationEngine(resolver, evaluator, cache)
        decision = await engine.authorize(user_id, resource, action)
    """

    def __init__(
        self,
        resolver: PermissionResolver,
        evaluator: PolicyEvaluator,
        cache: PermissionCache | None = None,
    ) -> None:
        """Initialize authorization engine.

        Args:
            resolver: Permission resolver.
            evaluator: Policy evaluator.
            cache: Optional permission cache.
        """
        self._resolver = resolver
        self._evaluator = evaluator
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
        auth_context = AuthorizationContext(
            user_id=user_id,
            resource=resource,
            action=action,
            organization_id=resource.organization_id,
            additional=context or {},
        )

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

        return decision

    async def check_permission(
        self,
        user_id: str,
        permission: str,
        resource: Resource | None = None,
    ) -> bool:
        """Check if user has a specific permission.

        Args:
            user_id: User ID.
            permission: Permission string (e.g., "assessment:read").
            resource: Optional resource for resource-specific check.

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
            from app.authorization.models.resource import ResourceType

            try:
                rt = ResourceType(resource_type)
            except ValueError:
                rt = resource_type
            resource = Resource(type=rt)

        decision = await self.authorize(user_id, resource, action)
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
