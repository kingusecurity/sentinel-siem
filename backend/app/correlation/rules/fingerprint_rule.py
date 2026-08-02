"""Fingerprint Rule for Sentinel SIEM Correlation Engine.

Fingerprint-based correlation rule.
"""

from __future__ import annotations

from typing import Any

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.rules.base import BaseCorrelationRule
from app.correlation.models.correlation_rule import RuleMatch


class FingerprintRule(BaseCorrelationRule):
    """Fingerprint correlation rule.

    Correlates findings with matching fingerprints.

    Example:
        rule = FingerprintRule()
        match = rule.match(finding_a, finding_b)
    """

    def __init__(self, **kwargs: Any) -> None:
        """Initialize rule.

        Args:
            **kwargs: Additional arguments.
        """
        super().__init__(
            rule_id="fingerprint_match",
            rule_name="Fingerprint Match",
            description="Correlate findings with matching fingerprints",
            priority=55,
            weight=0.65,
            **kwargs,
        )

    @property
    def rule_type(self) -> str:
        """Get rule type."""
        return "fingerprint"

    def match(
        self,
        finding_a: CanonicalFinding,
        finding_b: CanonicalFinding,
    ) -> RuleMatch:
        """Check if findings have matching fingerprints.

        Args:
            finding_a: First finding.
            finding_b: Second finding.

        Returns:
            Rule match result.
        """
        fp_a = self._extract_fingerprints(finding_a)
        fp_b = self._extract_fingerprints(finding_b)

        if not fp_a or not fp_b:
            return self._create_match(finding_a, finding_b, 0.0)

        # Find matching fingerprints
        matching = fp_a & fp_b

        if not matching:
            return self._create_match(finding_a, finding_b, 0.0)

        # Score based on overlap
        total = len(fp_a | fp_b)
        score = len(matching) / total if total > 0 else 0.0

        return self._create_match(
            finding_a,
            finding_b,
            score,
            {"matching_fingerprints": list(matching)},
        )

    def get_group_key(self, finding: CanonicalFinding) -> str | None:
        """Get group key for finding.

        Args:
            finding: Finding.

        Returns:
            Group key or None.
        """
        fingerprints = self._extract_fingerprints(finding)
        if not fingerprints:
            return None

        sorted_fp = sorted(fingerprints)
        return f"fingerprint:{'|'.join(sorted_fp)}"

    def _extract_fingerprints(self, finding: CanonicalFinding) -> set[str]:
        """Extract fingerprints from finding.

        Args:
            finding: Finding.

        Returns:
            Set of fingerprints.
        """
        fingerprints = set()

        # Check tags
        for tag in finding.tags:
            if tag.startswith("fingerprint:"):
                fingerprints.add(tag[12:])

        # Check raw metadata
        if "fingerprints" in finding.raw_metadata:
            fp = finding.raw_metadata["fingerprints"]
            if isinstance(fp, list):
                fingerprints.update(str(f) for f in fp)
            elif isinstance(fp, str):
                fingerprints.add(fp)

        # Check for banner/version info
        if "banner" in finding.raw_metadata:
            fingerprints.add(f"banner:{finding.raw_metadata['banner']}")

        if "version" in finding.raw_metadata:
            fingerprints.add(f"version:{finding.raw_metadata['version']}")

        return fingerprints
