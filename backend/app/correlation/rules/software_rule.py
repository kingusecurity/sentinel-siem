"""Software Rule for Sentinel SIEM Correlation Engine.

Software-based correlation rule.
"""

from __future__ import annotations

from typing import Any

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.rules.base import BaseCorrelationRule
from app.correlation.models.correlation_rule import RuleMatch


class SoftwareRule(BaseCorrelationRule):
    """Software correlation rule.

    Correlates findings affecting the same software.

    Example:
        rule = SoftwareRule()
        match = rule.match(finding_a, finding_b)
    """

    def __init__(self, **kwargs: Any) -> None:
        """Initialize rule.

        Args:
            **kwargs: Additional arguments.
        """
        super().__init__(
            rule_id="software_match",
            rule_name="Software Match",
            description="Correlate findings affecting the same software",
            priority=80,
            weight=0.9,
            **kwargs,
        )

    @property
    def rule_type(self) -> str:
        """Get rule type."""
        return "software"

    def match(
        self,
        finding_a: CanonicalFinding,
        finding_b: CanonicalFinding,
    ) -> RuleMatch:
        """Check if findings affect same software.

        Args:
            finding_a: First finding.
            finding_b: Second finding.

        Returns:
            Rule match result.
        """
        # Extract software from tags
        software_a = self._extract_software(finding_a)
        software_b = self._extract_software(finding_b)

        if not software_a or not software_b:
            return self._create_match(finding_a, finding_b, 0.0)

        # Find matching software
        matching = software_a & software_b

        if not matching:
            return self._create_match(finding_a, finding_b, 0.0)

        # Score based on overlap
        total = len(software_a | software_b)
        score = len(matching) / total if total > 0 else 0.0

        return self._create_match(
            finding_a,
            finding_b,
            score,
            {"matching_software": list(matching)},
        )

    def get_group_key(self, finding: CanonicalFinding) -> str | None:
        """Get group key for finding.

        Args:
            finding: Finding.

        Returns:
            Group key or None.
        """
        software = self._extract_software(finding)
        if not software:
            return None

        sorted_software = sorted(software)
        return f"software:{'|'.join(sorted_software)}"

    def _extract_software(self, finding: CanonicalFinding) -> set[str]:
        """Extract software from finding.

        Args:
            finding: Finding.

        Returns:
            Set of software identifiers.
        """
        software = set()

        # Check tags for software
        for tag in finding.tags:
            if tag.startswith("software:"):
                software.add(tag[9:])
            elif tag.startswith("product:"):
                software.add(tag[8:])

        # Check raw metadata
        if "software" in finding.raw_metadata:
            sw = finding.raw_metadata["software"]
            if isinstance(sw, list):
                software.update(sw)
            elif isinstance(sw, str):
                software.add(sw)

        # Check affected service as software
        if finding.affected_service:
            software.add(finding.affected_service.lower())

        return software
