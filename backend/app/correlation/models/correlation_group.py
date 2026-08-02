"""Correlation Group Model for Sentinel SIEM Correlation Engine.

Group of related findings for correlation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.normalization.canonical.finding import CanonicalFinding


@dataclass(frozen=True)
class CorrelationGroup:
    """Immutable correlation group.

    Groups related findings for correlation processing.

    Attributes:
        group_id: Group identifier.
        findings: Canonical findings.
        group_key: Grouping key.
        group_type: Type of grouping.
        created_at: Creation timestamp.
    """

    group_id: str = ""
    findings: list[CanonicalFinding] = field(default_factory=list)
    group_key: str = ""
    group_type: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def finding_count(self) -> int:
        """Get finding count."""
        return len(self.findings)

    @property
    def scanner_count(self) -> int:
        """Get unique scanner count."""
        return len(set(f.scanner_id for f in self.findings))

    @property
    def has_findings(self) -> bool:
        """Check if has findings."""
        return bool(self.findings)

    @property
    def scanners(self) -> list[str]:
        """Get unique scanners."""
        return list(set(f.scanner_id for f in self.findings))

    def get_findings_by_scanner(self, scanner_id: str) -> list[CanonicalFinding]:
        """Get findings by scanner.

        Args:
            scanner_id: Scanner identifier.

        Returns:
            List of findings.
        """
        return [f for f in self.findings if f.scanner_id == scanner_id]

    def add(self, finding: CanonicalFinding) -> CorrelationGroup:
        """Add finding (returns new group).

        Args:
            finding: Finding to add.

        Returns:
            New CorrelationGroup.
        """
        new_findings = list(self.findings) + [finding]
        return CorrelationGroup(
            group_id=self.group_id,
            findings=new_findings,
            group_key=self.group_key,
            group_type=self.group_type,
            created_at=self.created_at,
        )

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "group_id": self.group_id,
            "findings": [f.to_dict() for f in self.findings],
            "group_key": self.group_key,
            "group_type": self.group_type,
            "created_at": self.created_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CorrelationGroup:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            CorrelationGroup instance.
        """
        return cls(
            group_id=data.get("group_id", ""),
            findings=[CanonicalFinding.from_dict(f) for f in data.get("findings", [])],
            group_key=data.get("group_key", ""),
            group_type=data.get("group_type", ""),
            created_at=datetime.fromisoformat(data.get("created_at", datetime.now(timezone.utc).isoformat())),
        )
