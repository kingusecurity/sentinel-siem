"""Service Rule for Sentinel SIEM Correlation Engine.

Service-based correlation rule.
"""

from __future__ import annotations

from typing import Any

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.rules.base import BaseCorrelationRule
from app.correlation.models.correlation_rule import RuleMatch


class ServiceRule(BaseCorrelationRule):
    """Service correlation rule.

    Correlates findings affecting the same service.

    Example:
        rule = ServiceRule()
        match = rule.match(finding_a, finding_b)
    """

    def __init__(self, **kwargs: Any) -> None:
        """Initialize rule.

        Args:
            **kwargs: Additional arguments.
        """
        super().__init__(
            rule_id="service_match",
            rule_name="Service Match",
            description="Correlate findings affecting the same service",
            priority=70,
            weight=0.8,
            **kwargs,
        )

    @property
    def rule_type(self) -> str:
        """Get rule type."""
        return "service"

    def match(
        self,
        finding_a: CanonicalFinding,
        finding_b: CanonicalFinding,
    ) -> RuleMatch:
        """Check if findings affect same service.

        Args:
            finding_a: First finding.
            finding_b: Second finding.

        Returns:
            Rule match result.
        """
        service_a = finding_a.affected_service
        service_b = finding_b.affected_service

        if not service_a or not service_b:
            return self._create_match(finding_a, finding_b, 0.0)

        # Normalize
        norm_a = service_a.lower().strip()
        norm_b = service_b.lower().strip()

        if norm_a == norm_b:
            return self._create_match(
                finding_a,
                finding_b,
                1.0,
                {"service": norm_a},
            )

        # Partial match
        if norm_a in norm_b or norm_b in norm_a:
            return self._create_match(
                finding_a,
                finding_b,
                0.7,
                {"service_a": norm_a, "service_b": norm_b},
            )

        return self._create_match(finding_a, finding_b, 0.0)

    def get_group_key(self, finding: CanonicalFinding) -> str | None:
        """Get group key for finding.

        Args:
            finding: Finding.

        Returns:
            Group key or None.
        """
        if not finding.affected_service:
            return None

        return f"service:{finding.affected_service.lower().strip()}"
