"""Provenance Model for Sentinel SIEM Correlation Engine.

Provenance tracking for correlated findings.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class ProvenanceRecord:
    """Immutable provenance record.

    Tracks the origin and history of correlated findings.

    Attributes:
        finding_id: Original finding ID.
        scanner_id: Source scanner.
        detected_at: Detection timestamp.
        normalized_at: Normalization timestamp.
        correlated_at: Correlation timestamp.
        confidence_at_detection: Confidence at detection.
    """

    finding_id: str = ""
    scanner_id: str = ""
    detected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    normalized_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    correlated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    confidence_at_detection: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "finding_id": self.finding_id,
            "scanner_id": self.scanner_id,
            "detected_at": self.detected_at.isoformat(),
            "normalized_at": self.normalized_at.isoformat(),
            "correlated_at": self.correlated_at.isoformat(),
            "confidence_at_detection": self.confidence_at_detection,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProvenanceRecord:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            ProvenanceRecord instance.
        """
        return cls(
            finding_id=data.get("finding_id", ""),
            scanner_id=data.get("scanner_id", ""),
            detected_at=datetime.fromisoformat(data.get("detected_at", datetime.now(timezone.utc).isoformat())),
            normalized_at=datetime.fromisoformat(data.get("normalized_at", datetime.now(timezone.utc).isoformat())),
            correlated_at=datetime.fromisoformat(data.get("correlated_at", datetime.now(timezone.utc).isoformat())),
            confidence_at_detection=data.get("confidence_at_detection", 0.0),
        )


@dataclass(frozen=True)
class ProvenanceChain:
    """Immutable provenance chain.

    Complete provenance history for a correlated finding.

    Attributes:
        chain_id: Chain identifier.
        records: Provenance records.
        created_at: Chain creation time.
        updated_at: Last update time.
    """

    chain_id: str = ""
    records: list[ProvenanceRecord] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def scanner_count(self) -> int:
        """Get unique scanner count."""
        return len(set(r.scanner_id for r in self.records))

    @property
    def finding_count(self) -> int:
        """Get finding count."""
        return len(self.records)

    @property
    def earliest_detection(self) -> datetime | None:
        """Get earliest detection time."""
        if not self.records:
            return None
        return min(r.detected_at for r in self.records)

    @property
    def latest_detection(self) -> datetime | None:
        """Get latest detection time."""
        if not self.records:
            return None
        return max(r.detected_at for r in self.records)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "chain_id": self.chain_id,
            "records": [r.to_dict() for r in self.records],
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProvenanceChain:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            ProvenanceChain instance.
        """
        return cls(
            chain_id=data.get("chain_id", ""),
            records=[ProvenanceRecord.from_dict(r) for r in data.get("records", [])],
            created_at=datetime.fromisoformat(data.get("created_at", datetime.now(timezone.utc).isoformat())),
            updated_at=datetime.fromisoformat(data.get("updated_at", datetime.now(timezone.utc).isoformat())),
        )
