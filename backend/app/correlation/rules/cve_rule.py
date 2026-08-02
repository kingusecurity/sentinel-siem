"""CVE Rule for Sentinel SIEM Correlation Engine.

CVE-based correlation rule.
"""

from __future__ import annotations

from typing import Any

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.rules.base import BaseCorrelationRule
from app.correlation.models.correlation_rule import RuleMatch


class CVERule(BaseCorrelationRule):
    """CVE correlation rule.

    Correlates findings with matching CVE identifiers.

    Example:
        rule = CVERule()
        match = rule.match(finding_a, finding_b)
    """

    def __init__(self, **kwargs: Any) -> None:
        """Initialize rule.

        Args:
            **kwargs: Additional arguments.
        """
        super().__init__(
            rule_id="cve_match",
            rule_name="CVE Match",
            description="Correlate findings with matching CVE identifiers",
            priority=100,
            weight=1.0,
            **kwargs,
        )

    @property
    def rule_type(self) -> str:
        """Get rule type."""
        return "cve"

    def match(
        self,
        finding_a: CanonicalFinding,
        finding_b: CanonicalFinding,
    ) -> RuleMatch:
        """Check if findings have matching CVEs.

        Args:
            finding_a: First finding.
            finding_b: Second finding.

        Returns:
            Rule match result.
        """
        # Skip if either has no CVEs
        if not finding_a.cve_ids or not finding_b.cve_ids:
            return self._create_match(finding_a, finding_b, 0.0)

        # Find matching CVEs
        set_a = set(finding_a.cve_ids)
        set_b = set(finding_b.cve_ids)
        matching = set_a & set_b

        if not matching:
            return self._create_match(finding_a, finding_b, 0.0)

        # Score based on number of matching CVEs
        total = len(set_a | set_b)
        score = len(matching) / total if total > 0 else 0.0

        return self._create_match(
            finding_a,
            finding_b,
            score,
            {"matching_cves": list(matching)},
        )

    def get_group_key(self, finding: CanonicalFinding) -> str | None:
        """Get group key for finding.

        Args:
            finding: Finding.

        Returns:
            Group key or None.
        """
        if not finding.cve_ids:
            return None

        # Sort CVEs for consistent grouping
        sorted_cves = sorted(finding.cve_ids)
        return f"cve:{'|'.join(sorted_cves)}"
