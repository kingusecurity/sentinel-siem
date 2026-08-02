"""Evidence Bundle Model for Sentinel SIEM Correlation Engine.

Bundled evidence from multiple findings.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.normalization.canonical.evidence import Evidence


@dataclass(frozen=True)
class EvidenceBundle:
    """Immutable evidence bundle.

    Bundles evidence from multiple correlated findings.

    Attributes:
        bundle_id: Bundle identifier.
        evidence: Evidence records.
        sources: Scanner sources.
        total_count: Total evidence count.
    """

    bundle_id: str = ""
    evidence: list[Evidence] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    total_count: int = 0

    def __post_init__(self) -> None:
        """Validate after initialization."""
        object.__setattr__(self, 'total_count', len(self.evidence))

    @property
    def has_evidence(self) -> bool:
        """Check if has evidence."""
        return bool(self.evidence)

    @property
    def source_count(self) -> int:
        """Get unique source count."""
        return len(set(self.sources))

    def get_by_type(self, evidence_type: str) -> list[Evidence]:
        """Get evidence by type.

        Args:
            evidence_type: Evidence type.

        Returns:
            List of evidence.
        """
        return [e for e in self.evidence if e.evidence_type == evidence_type]

    def get_by_source(self, source: str) -> list[Evidence]:
        """Get evidence by source.

        Args:
            source: Scanner source.

        Returns:
            List of evidence.
        """
        return [e for e in self.evidence if e.source == source]

    def add(self, evidence: Evidence) -> EvidenceBundle:
        """Add evidence (returns new bundle).

        Args:
            evidence: Evidence to add.

        Returns:
            New EvidenceBundle.
        """
        new_evidence = list(self.evidence) + [evidence]
        new_sources = list(self.sources)
        if evidence.source and evidence.source not in new_sources:
            new_sources.append(evidence.source)

        return EvidenceBundle(
            bundle_id=self.bundle_id,
            evidence=new_evidence,
            sources=new_sources,
        )

    def merge(self, other: EvidenceBundle) -> EvidenceBundle:
        """Merge with another bundle.

        Args:
            other: Other bundle.

        Returns:
            New merged EvidenceBundle.
        """
        # Deduplicate by evidence_id
        existing_ids = {e.evidence_id for e in self.evidence}
        new_evidence = list(self.evidence)

        for e in other.evidence:
            if e.evidence_id not in existing_ids:
                new_evidence.append(e)
                existing_ids.add(e.evidence_id)

        new_sources = list(set(self.sources + other.sources))

        return EvidenceBundle(
            bundle_id=self.bundle_id or other.bundle_id,
            evidence=new_evidence,
            sources=new_sources,
        )

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "bundle_id": self.bundle_id,
            "evidence": [e.to_dict() for e in self.evidence],
            "sources": self.sources,
            "total_count": self.total_count,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EvidenceBundle:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            EvidenceBundle instance.
        """
        return cls(
            bundle_id=data.get("bundle_id", ""),
            evidence=[Evidence.from_dict(e) for e in data.get("evidence", [])],
            sources=data.get("sources", []),
        )
