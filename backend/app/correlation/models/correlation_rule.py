"""Correlation Rule Model for Sentinel SIEM Correlation Engine.

Correlation rule definitions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from app.normalization.canonical.finding import CanonicalFinding


@dataclass(frozen=True)
class CorrelationRule:
    """Immutable correlation rule.

    Defines a rule for correlating findings.

    Attributes:
        rule_id: Rule identifier.
        rule_name: Rule name.
        description: Rule description.
        rule_type: Rule type.
        priority: Rule priority.
        enabled: Whether rule is enabled.
        weight: Rule weight for scoring.
        tags: Rule tags.
    """

    rule_id: str = ""
    rule_name: str = ""
    description: str = ""
    rule_type: str = ""
    priority: int = 0
    enabled: bool = True
    weight: float = 1.0
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "description": self.description,
            "rule_type": self.rule_type,
            "priority": self.priority,
            "enabled": self.enabled,
            "weight": self.weight,
            "tags": self.tags,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CorrelationRule:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            CorrelationRule instance.
        """
        return cls(
            rule_id=data.get("rule_id", ""),
            rule_name=data.get("rule_name", ""),
            description=data.get("description", ""),
            rule_type=data.get("rule_type", ""),
            priority=data.get("priority", 0),
            enabled=data.get("enabled", True),
            weight=data.get("weight", 1.0),
            tags=data.get("tags", []),
        )


@dataclass(frozen=True)
class RuleMatch:
    """Immutable rule match result.

    Result of matching a rule against findings.

    Attributes:
        rule: Correlation rule.
        finding_a: First finding.
        finding_b: Second finding.
        match_score: Match score.
        match_details: Match details.
    """

    rule: CorrelationRule = field(default_factory=CorrelationRule)
    finding_a: CanonicalFinding = field(default_factory=CanonicalFinding)
    finding_b: CanonicalFinding = field(default_factory=CanonicalFinding)
    match_score: float = 0.0
    match_details: dict[str, Any] = field(default_factory=dict)

    @property
    def is_match(self) -> bool:
        """Check if match."""
        return self.match_score > 0.0

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "rule": self.rule.to_dict(),
            "finding_a_id": self.finding_a.finding_id,
            "finding_b_id": self.finding_b.finding_id,
            "match_score": self.match_score,
            "match_details": self.match_details,
        }
