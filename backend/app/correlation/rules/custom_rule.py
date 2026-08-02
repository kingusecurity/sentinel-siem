"""Custom Rule for Sentinel SIEM Correlation Engine.

Custom correlation rule support.
"""

from __future__ import annotations

from typing import Any, Callable

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.rules.base import BaseCorrelationRule
from app.correlation.models.correlation_rule import RuleMatch


class CustomRule(BaseCorrelationRule):
    """Custom correlation rule.

    Allows custom matching logic via callbacks.

    Example:
        def my_match(a, b):
            return a.title == b.title

        rule = CustomRule(
            rule_id="custom_1",
            match_fn=my_match,
        )
    """

    def __init__(
        self,
        match_fn: Callable[[CanonicalFinding, CanonicalFinding], bool] | None = None,
        group_key_fn: Callable[[CanonicalFinding], str | None] | None = None,
        **kwargs: Any,
    ) -> None:
        """Initialize rule.

        Args:
            match_fn: Custom match function.
            group_key_fn: Custom group key function.
            **kwargs: Additional arguments.
        """
        super().__init__(
            rule_id=kwargs.pop("rule_id", "custom"),
            rule_name=kwargs.pop("rule_name", "Custom Rule"),
            description=kwargs.pop("description", "Custom correlation rule"),
            priority=kwargs.pop("priority", 50),
            weight=kwargs.pop("weight", 0.5),
            **kwargs,
        )
        self._match_fn = match_fn
        self._group_key_fn = group_key_fn

    @property
    def rule_type(self) -> str:
        """Get rule type."""
        return "custom"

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
        if self._match_fn is None:
            return self._create_match(finding_a, finding_b, 0.0)

        try:
            is_match = self._match_fn(finding_a, finding_b)
            score = 1.0 if is_match else 0.0
            return self._create_match(finding_a, finding_b, score)
        except Exception:
            return self._create_match(finding_a, finding_b, 0.0)

    def get_group_key(self, finding: CanonicalFinding) -> str | None:
        """Get group key for finding.

        Args:
            finding: Finding.

        Returns:
            Group key or None.
        """
        if self._group_key_fn is None:
            return None

        try:
            return self._group_key_fn(finding)
        except Exception:
            return None


class LambdaRule(CustomRule):
    """Lambda correlation rule.

    Shorthand for lambda-based rules.

    Example:
        rule = LambdaRule(
            rule_id="lambda_1",
            match_fn=lambda a, b: a.title == b.title,
        )
    """

    pass
