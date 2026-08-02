"""Registry for Sentinel SIEM Correlation Engine.

Rule registry management.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.correlation.rules.base import BaseCorrelationRule
from app.correlation.rules.cve_rule import CVERule
from app.correlation.rules.software_rule import SoftwareRule
from app.correlation.rules.service_rule import ServiceRule
from app.correlation.rules.network_rule import NetworkRule
from app.correlation.rules.web_rule import WebRule
from app.correlation.rules.fingerprint_rule import FingerprintRule

logger = structlog.get_logger()


class RuleRegistry:
    """Rule registry.

    Central registry for correlation rules.

    Example:
        registry = RuleRegistry()
        registry.register(CVERule())
        rules = registry.get_rules()
    """

    def __init__(self) -> None:
        """Initialize registry."""
        self._rules: dict[str, BaseCorrelationRule] = {}

    def register(self, rule: BaseCorrelationRule) -> None:
        """Register rule.

        Args:
            rule: Rule to register.

        Raises:
            ValueError: If rule already registered.
        """
        rule_id = rule.rule_id
        if rule_id in self._rules:
            raise ValueError(f"Rule already registered: {rule_id}")

        self._rules[rule_id] = rule

        logger.info(
            "rule_registered",
            rule_id=rule_id,
            rule_type=rule.rule_type,
        )

    def unregister(self, rule_id: str) -> BaseCorrelationRule:
        """Unregister rule.

        Args:
            rule_id: Rule identifier.

        Returns:
            Removed rule.

        Raises:
            KeyError: If rule not found.
        """
        rule = self._rules.pop(rule_id)

        logger.info(
            "rule_unregistered",
            rule_id=rule_id,
        )

        return rule

    def get(self, rule_id: str) -> BaseCorrelationRule | None:
        """Get rule by ID.

        Args:
            rule_id: Rule identifier.

        Returns:
            Rule or None.
        """
        return self._rules.get(rule_id)

    def has(self, rule_id: str) -> bool:
        """Check if rule is registered.

        Args:
            rule_id: Rule identifier.

        Returns:
            True if registered.
        """
        return rule_id in self._rules

    def get_rules(
        self,
        enabled_only: bool = True,
        rule_type: str | None = None,
    ) -> list[BaseCorrelationRule]:
        """Get rules.

        Args:
            enabled_only: Only return enabled rules.
            rule_type: Filter by rule type.

        Returns:
            List of rules.
        """
        rules = list(self._rules.values())

        if enabled_only:
            rules = [r for r in rules if r.rule.enabled]

        if rule_type:
            rules = [r for r in rules if r.rule_type == rule_type]

        return sorted(rules, key=lambda r: r.rule.priority, reverse=True)

    def get_by_type(self, rule_type: str) -> list[BaseCorrelationRule]:
        """Get rules by type.

        Args:
            rule_type: Rule type.

        Returns:
            List of rules.
        """
        return [r for r in self._rules.values() if r.rule_type == rule_type]

    def clear(self) -> None:
        """Clear all rules."""
        self._rules.clear()
        logger.info("registry_cleared")

    @classmethod
    def create_default(cls) -> RuleRegistry:
        """Create default registry with built-in rules.

        Returns:
            Default registry.
        """
        registry = cls()

        # Register default rules
        registry.register(CVERule())
        registry.register(SoftwareRule())
        registry.register(ServiceRule())
        registry.register(NetworkRule())
        registry.register(WebRule())
        registry.register(FingerprintRule())

        return registry


# Global registry instance
_default_registry: RuleRegistry | None = None


def get_registry() -> RuleRegistry:
    """Get default rule registry.

    Returns:
        Default registry.
    """
    global _default_registry
    if _default_registry is None:
        _default_registry = RuleRegistry.create_default()
    return _default_registry
