"""Base Rule for Sentinel SIEM Correlation Engine.

Base correlation rule interface.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.models.correlation_rule import CorrelationRule, RuleMatch


class BaseCorrelationRule(ABC):
    """Base correlation rule.

    Abstract base class for all correlation rules.

    Example:
        class MyRule(BaseCorrelationRule):
            def match(self, finding_a, finding_b):
                return finding_a.title == finding_b.title
    """

    def __init__(
        self,
        rule_id: str = "",
        rule_name: str = "",
        description: str = "",
        priority: int = 0,
        weight: float = 1.0,
        enabled: bool = True,
    ) -> None:
        """Initialize rule.

        Args:
            rule_id: Rule identifier.
            rule_name: Rule name.
            description: Rule description.
            priority: Rule priority.
            weight: Rule weight.
            enabled: Whether rule is enabled.
        """
        self._rule = CorrelationRule(
            rule_id=rule_id or self.__class__.__name__,
            rule_name=rule_name or self.__class__.__name__,
            description=description,
            rule_type=self.rule_type,
            priority=priority,
            enabled=enabled,
            weight=weight,
        )

    @property
    def rule(self) -> CorrelationRule:
        """Get rule."""
        return self._rule

    @property
    def rule_id(self) -> str:
        """Get rule ID."""
        return self._rule.rule_id

    @property
    def rule_type(self) -> str:
        """Get rule type."""
        return "base"

    @property
    def weight(self) -> float:
        """Get rule weight."""
        return self._rule.weight

    @abstractmethod
    def match(
        self,
        finding_a: CanonicalFinding,
        finding_b: CanonicalFinding,
    ) -> RuleMatch:
        """Check if findings match.

        Args:
            finding_a: First finding.
            finding_b: Second finding.

        Returns:
            Rule match result.
        """
        ...

    @abstractmethod
    def get_group_key(self, finding: CanonicalFinding) -> str | None:
        """Get group key for finding.

        Args:
            finding: Finding.

        Returns:
            Group key or None if not applicable.
        """
        ...

    def can_apply(self, finding: CanonicalFinding) -> bool:
        """Check if rule can apply to finding.

        Args:
            finding: Finding.

        Returns:
            True if rule can apply.
        """
        return True

    def _create_match(
        self,
        finding_a: CanonicalFinding,
        finding_b: CanonicalFinding,
        score: float,
        details: dict[str, Any] | None = None,
    ) -> RuleMatch:
        """Create rule match.

        Args:
            finding_a: First finding.
            finding_b: Second finding.
            score: Match score.
            details: Match details.

        Returns:
            Rule match.
        """
        return RuleMatch(
            rule=self._rule,
            finding_a=finding_a,
            finding_b=finding_b,
            match_score=score * self._rule.weight,
            match_details=details or {},
        )
