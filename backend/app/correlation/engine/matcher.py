"""Matcher for Sentinel SIEM Correlation Engine.

Finding matching engine.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.rules.base import BaseCorrelationRule
from app.correlation.models.correlation_rule import RuleMatch

logger = structlog.get_logger()


class FindingMatcher:
    """Finding matcher.

    Matches findings using correlation rules.

    Example:
        matcher = FindingMatcher()
        matches = matcher.find_matches(finding, findings, rules)
    """

    def __init__(
        self,
        rules: list[BaseCorrelationRule] | None = None,
        min_score: float = 0.0,
    ) -> None:
        """Initialize matcher.

        Args:
            rules: Correlation rules.
            min_score: Minimum match score.
        """
        self._rules = rules or []
        self._min_score = min_score

    @property
    def rules(self) -> list[BaseCorrelationRule]:
        """Get rules."""
        return self._rules.copy()

    def add_rule(self, rule: BaseCorrelationRule) -> None:
        """Add rule.

        Args:
            rule: Correlation rule.
        """
        self._rules.append(rule)

    def remove_rule(self, rule_id: str) -> bool:
        """Remove rule.

        Args:
            rule_id: Rule identifier.

        Returns:
            True if removed.
        """
        for i, rule in enumerate(self._rules):
            if rule.rule_id == rule_id:
                del self._rules[i]
                return True
        return False

    def find_matches(
        self,
        finding: CanonicalFinding,
        candidates: list[CanonicalFinding],
        rules: list[BaseCorrelationRule] | None = None,
    ) -> list[RuleMatch]:
        """Find matches for finding.

        Args:
            finding: Target finding.
            candidates: Candidate findings.
            rules: Rules to use.

        Returns:
            List of rule matches.
        """
        rules = rules or self._rules
        all_matches = []

        for candidate in candidates:
            if candidate.finding_id == finding.finding_id:
                continue

            matches = self.match_findings(finding, candidate, rules)
            all_matches.extend(matches)

        # Filter by minimum score
        return [m for m in all_matches if m.match_score >= self._min_score]

    def match_findings(
        self,
        finding_a: CanonicalFinding,
        finding_b: CanonicalFinding,
        rules: list[BaseCorrelationRule] | None = None,
    ) -> list[RuleMatch]:
        """Match two findings.

        Args:
            finding_a: First finding.
            finding_b: Second finding.
            rules: Rules to use.

        Returns:
            List of rule matches.
        """
        rules = rules or self._rules
        matches = []

        for rule in rules:
            if not rule.rule.enabled:
                continue

            if not rule.can_apply(finding_a) or not rule.can_apply(finding_b):
                continue

            try:
                match = rule.match(finding_a, finding_b)
                if match.is_match:
                    matches.append(match)
            except Exception as e:
                logger.warning(
                    "rule_error",
                    rule_id=rule.rule_id,
                    error=str(e),
                )

        return matches

    def find_group_key(
        self,
        finding: CanonicalFinding,
        rules: list[BaseCorrelationRule] | None = None,
    ) -> str | None:
        """Find group key for finding.

        Args:
            finding: Finding.
            rules: Rules to use.

        Returns:
            Group key or None.
        """
        rules = rules or self._rules

        for rule in rules:
            if not rule.rule.enabled:
                continue

            try:
                key = rule.get_group_key(finding)
                if key:
                    return key
            except Exception:
                continue

        return None
