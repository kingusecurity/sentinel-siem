"""Requires Policy Decorator for Sentinel SIEM.

Decorator for policy-based authorization.
"""

from __future__ import annotations

import functools
from typing import Any, Callable, TypeVar

import structlog

logger = structlog.get_logger()

F = TypeVar("F", bound=Callable[..., Any])


class RequiresPolicy:
    """Decorator class for requiring policy evaluation.

    Can be used as a decorator or FastAPI dependency.

    Example:
        @requires_policy(AssessmentPolicy())
        async def assessment_endpoint():
            ...

        # As FastAPI dependency
        @router.get("/assessments", dependencies=[Depends(RequiresPolicy(AssessmentPolicy()))])
        async def list_assessments():
            ...
    """

    def __init__(
        self,
        policy: Any,
        resource_type: str | None = None,
    ) -> None:
        """Initialize policy requirement.

        Args:
            policy: Policy instance to evaluate.
            resource_type: Optional resource type override.
        """
        self.policy = policy
        self.resource_type = resource_type

    def __call__(self, func: F) -> F:
        """Use as decorator.

        Args:
            func: Function to decorate.

        Returns:
            Decorated function.
        """

        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            # Get authorization service from kwargs
            authz_service = kwargs.get("authorization_service")
            user = kwargs.get("current_user")
            resource = kwargs.get("resource")
            action = kwargs.get("action")

            if authz_service is None or user is None:
                logger.warning("Missing authorization context")
                raise PermissionError("Authorization context not available")

            user_id = user.get("id") if isinstance(user, dict) else user.id

            # Build context
            from app.authorization.models.resource import AuthorizationContext

            context = AuthorizationContext(
                user_id=user_id,
                resource=resource,
                action=action,
                organization_id=kwargs.get("organization_id"),
            )

            # Evaluate policy
            decision = await self.policy.evaluate(context)

            if not decision.is_allowed:
                logger.warning(
                    "Policy evaluation denied access",
                    user_id=str(user_id),
                    policy=self.policy.name,
                    reason=decision.reason,
                )
                raise PermissionError(decision.reason)

            return await func(*args, **kwargs)

        return wrapper  # type: ignore

    async def __call__(
        self,
        func: Callable[..., Any] | None = None,
        **kwargs: Any,
    ) -> Any:
        """FastAPI dependency callable.

        Args:
            func: Optional function being decorated.
            **kwargs: Dependencies.

        Returns:
            Result or dependency.
        """
        current_user = kwargs.get("current_user")
        resource = kwargs.get("resource")
        action = kwargs.get("action")

        if current_user is None:
            raise PermissionError("Authentication required")

        user_id = current_user.get("id") if isinstance(current_user, dict) else current_user.id

        # Build context
        from app.authorization.models.resource import AuthorizationContext

        context = AuthorizationContext(
            user_id=user_id,
            resource=resource,
            action=action,
            organization_id=kwargs.get("organization_id"),
        )

        # Evaluate policy
        decision = await self.policy.evaluate(context)

        if not decision.is_allowed:
            raise PermissionError(decision.reason)


def requires_policy(
    policy: Any,
    resource_type: str | None = None,
) -> RequiresPolicy:
    """Create a policy requirement decorator.

    Args:
        policy: Policy instance.
        resource_type: Optional resource type.

    Returns:
        Policy requirement decorator.
    """
    return RequiresPolicy(policy, resource_type)
