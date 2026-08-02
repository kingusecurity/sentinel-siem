"""Network Rule for Sentinel SIEM Correlation Engine.

Network-based correlation rule.
"""

from __future__ import annotations

from typing import Any

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.rules.base import BaseCorrelationRule
from app.correlation.models.correlation_rule import RuleMatch


class NetworkRule(BaseCorrelationRule):
    """Network correlation rule.

    Correlates findings on same host/port.

    Example:
        rule = NetworkRule()
        match = rule.match(finding_a, finding_b)
    """

    def __init__(self, **kwargs: Any) -> None:
        """Initialize rule.

        Args:
            **kwargs: Additional arguments.
        """
        super().__init__(
            rule_id="network_match",
            rule_name="Network Match",
            description="Correlate findings on same host and port",
            priority=60,
            weight=0.7,
            **kwargs,
        )

    @property
    def rule_type(self) -> str:
        """Get rule type."""
        return "network"

    def match(
        self,
        finding_a: CanonicalFinding,
        finding_b: CanonicalFinding,
    ) -> RuleMatch:
        """Check if findings are on same network.

        Args:
            finding_a: First finding.
            finding_b: Second finding.

        Returns:
            Rule match result.
        """
        # Check asset match
        asset_match = self._check_asset_match(finding_a, finding_b)

        # Check port match
        port_match = self._check_port_match(finding_a, finding_b)

        # Calculate score
        if asset_match and port_match:
            score = 1.0
        elif asset_match:
            score = 0.7
        elif port_match:
            score = 0.4
        else:
            score = 0.0

        return self._create_match(
            finding_a,
            finding_b,
            score,
            {"asset_match": asset_match, "port_match": port_match},
        )

    def get_group_key(self, finding: CanonicalFinding) -> str | None:
        """Get group key for finding.

        Args:
            finding: Finding.

        Returns:
            Group key or None.
        """
        asset_id = finding.asset_id
        if not asset_id:
            return None

        port = finding.affected_port
        if port is not None:
            return f"network:{asset_id}:{port}"
        return f"network:{asset_id}"

    def _check_asset_match(
        self,
        finding_a: CanonicalFinding,
        finding_b: CanonicalFinding,
    ) -> bool:
        """Check if assets match.

        Args:
            finding_a: First finding.
            finding_b: Second finding.

        Returns:
            True if assets match.
        """
        # Check asset_id
        if finding_a.asset_id and finding_b.asset_id:
            return finding_a.asset_id == finding_b.asset_id

        return False

    def _check_port_match(
        self,
        finding_a: CanonicalFinding,
        finding_b: CanonicalFinding,
    ) -> bool:
        """Check if ports match.

        Args:
            finding_a: First finding.
            finding_b: Second finding.

        Returns:
            True if ports match.
        """
        if finding_a.affected_port is None or finding_b.affected_port is None:
            return False

        return finding_a.affected_port == finding_b.affected_port
