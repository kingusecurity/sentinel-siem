"""Base Policy for Sentinel SIEM.

Base classes for authorization policies.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any
from dataclasses import dataclass

from app.authorization.models.resource import (
    Resource,
    ResourceAction,
    AuthorizationContext,
)
from app.authorization.engine.decision import AuthorizationDecision


class BasePolicy(ABC):
    """Base authorization policy.

    All resource-specific policies should extend this class.

    Example:
        class MyPolicy(BasePolicy):
            async def evaluate(self, context: AuthorizationContext) -> AuthorizationDecision:
                ...
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Get policy name."""
        ...

    @property
    @abstractmethod
    def resource_type(self) -> str:
        """Get resource type this policy applies to."""
        ...

    @abstractmethod
    async def evaluate(
        self,
        context: AuthorizationContext,
    ) -> AuthorizationDecision:
        """Evaluate policy against context.

        Args:
            context: Authorization context.

        Returns:
            Authorization decision.
        """
        ...

    async def check_owner(
        self,
        context: AuthorizationContext,
    ) -> bool:
        """Check if user is resource owner.

        Args:
            context: Authorization context.

        Returns:
            True if user is owner.
        """
        if not context.resource or not context.resource.owner_id:
            return False
        return context.user_id == context.resource.owner_id

    async def check_organization(
        self,
        context: AuthorizationContext,
    ) -> bool:
        """Check if user is in same organization.

        Args:
            context: Authorization context.

        Returns:
            True if same organization.
        """
        if not context.resource or not context.resource.organization_id:
            return False
        return context.organization_id == context.resource.organization_id

    def _allow(
        self,
        reason: str = "Policy allows access",
        **kwargs: Any,
    ) -> AuthorizationDecision:
        """Create allow decision.

        Args:
            reason: Allow reason.

        Returns:
            Allow decision.
        """
        return AuthorizationDecision.allow(
            reason=reason,
            policy_id=self.name,
            **kwargs,
        )

    def _deny(
        self,
        reason: str = "Policy denies access",
        **kwargs: Any,
    ) -> AuthorizationDecision:
        """Create deny decision.

        Args:
            reason: Deny reason.

        Returns:
            Deny decision.
        """
        return AuthorizationDecision.deny(
            reason=reason,
            policy_id=self.name,
            **kwargs,
        )

    def _not_applicable(
        self,
        reason: str = "Policy not applicable",
        **kwargs: Any,
    ) -> AuthorizationDecision:
        """Create not applicable decision.

        Args:
            reason: Reason.

        Returns:
            Not applicable decision.
        """
        return AuthorizationDecision.not_applicable(
            reason=reason,
            **kwargs,
        )


class PolicyRegistry:
    """Registry for authorization policies.

    Example:
        registry = PolicyRegistry()
        registry.register(AssessmentPolicy())
        policies = registry.get_policies_for_resource("assessment")
    """

    def __init__(self) -> None:
        """Initialize policy registry."""
        self._policies: dict[str, BasePolicy] = {}

    def register(self, policy: BasePolicy) -> None:
        """Register a policy.

        Args:
            policy: Policy to register.
        """
        self._policies[policy.name] = policy

    def unregister(self, name: str) -> None:
        """Unregister a policy.

        Args:
            name: Policy name.
        """
        self._policies.pop(name, None)

    def get_policy(self, name: str) -> BasePolicy | None:
        """Get a policy by name.

        Args:
            name: Policy name.

        Returns:
            Policy or None.
        """
        return self._policies.get(name)

    def get_policies_for_resource(self, resource_type: str) -> list[BasePolicy]:
        """Get all policies for a resource type.

        Args:
            resource_type: Resource type.

        Returns:
            List of policies.
        """
        return [
            p for p in self._policies.values()
            if p.resource_type == resource_type or p.resource_type == "*"
        ]

    def get_all_policies(self) -> list[BasePolicy]:
        """Get all registered policies.

        Returns:
            List of all policies.
        """
        return list(self._policies.values())
