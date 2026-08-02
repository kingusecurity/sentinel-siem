"""Policy Registry for Sentinel SIEM.

Centralized registry for authorization policies.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.authorization.policies.base import Policy
from app.authorization.policies.assessment import AssessmentPolicy
from app.authorization.policies.asset import AssetPolicy
from app.authorization.policies.report import ReportPolicy
from app.authorization.policies.plugin import PluginPolicy
from app.authorization.policies.administration import AdministrationPolicy


logger = structlog.get_logger()


class PolicyRegistry:
    """Registry for authorization policies.

    Centralizes policy registration and lookup.

    Example:
        registry = PolicyRegistry()
        registry.register("assessment", AssessmentPolicy())
        policy = registry.get("assessment")
    """

    def __init__(self) -> None:
        """Initialize registry."""
        self._policies: dict[str, Policy] = {}

    def register(self, name: str, policy: Policy) -> None:
        """Register a policy.

        Args:
            name: Policy name/key.
            policy: Policy instance.

        Raises:
            ValueError: If name already registered.
        """
        if name in self._policies:
            raise ValueError(f"Policy already registered: {name}")

        self._policies[name] = policy
        logger.info("policy_registered", name=name, policy_type=type(policy).__name__)

    def unregister(self, name: str) -> Policy:
        """Unregister a policy.

        Args:
            name: Policy name.

        Returns:
            Removed policy.

        Raises:
            KeyError: If policy not found.
        """
        policy = self._policies.pop(name)
        logger.info("policy_unregistered", name=name)
        return policy

    def get(self, name: str) -> Policy:
        """Get a policy by name.

        Args:
            name: Policy name.

        Returns:
            Policy instance.

        Raises:
            KeyError: If policy not found.
        """
        if name not in self._policies:
            raise KeyError(f"Policy not found: {name}")
        return self._policies[name]

    def has(self, name: str) -> bool:
        """Check if policy is registered.

        Args:
            name: Policy name.

        Returns:
            True if registered.
        """
        return name in self._policies

    def list_policies(self) -> list[str]:
        """List all registered policy names.

        Returns:
            List of policy names.
        """
        return list(self._policies.keys())

    def clear(self) -> None:
        """Clear all registered policies."""
        self._policies.clear()
        logger.info("policies_cleared")

    def register_defaults(self) -> None:
        """Register default policies.

        Registers all built-in policies.
        """
        self.register("assessment", AssessmentPolicy())
        self.register("asset", AssetPolicy())
        self.register("report", ReportPolicy())
        self.register("plugin", PluginPolicy())
        self.register("administration", AdministrationPolicy())

        logger.info(
            "default_policies_registered",
            policies=self.list_policies(),
        )


# Global registry instance
_default_registry: PolicyRegistry | None = None


def get_policy_registry() -> PolicyRegistry:
    """Get the default policy registry.

    Returns:
        Default policy registry.
    """
    global _default_registry
    if _default_registry is None:
        _default_registry = PolicyRegistry()
        _default_registry.register_defaults()
    return _default_registry
