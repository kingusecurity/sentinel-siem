"""Evidence Model for Sentinel SIEM Reporting Engine.

Evidence reporting models.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class EvidenceEntry:
    """Immutable evidence entry.

    Represents evidence for reporting.

    Attributes:
        evidence_id: Evidence identifier.
        finding_id: Related finding ID.
        evidence_type: Evidence type.
        title: Evidence title.
        description: Evidence description.
        content: Evidence content.
        source: Evidence source.
        timestamp: Evidence timestamp.
        tags: Evidence tags.
    """

    evidence_id: str = ""
    finding_id: str = ""
    evidence_type: str = ""
    title: str = ""
    description: str = ""
    content: str = ""
    source: str = ""
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "evidence_id": self.evidence_id,
            "finding_id": self.finding_id,
            "evidence_type": self.evidence_type,
            "title": self.title,
            "description": self.description,
            "content": self.content,
            "source": self.source,
            "timestamp": self.timestamp.isoformat(),
            "tags": self.tags,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EvidenceEntry:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            EvidenceEntry instance.
        """
        return cls(
            evidence_id=data.get("evidence_id", ""),
            finding_id=data.get("finding_id", ""),
            evidence_type=data.get("evidence_type", ""),
            title=data.get("title", ""),
            description=data.get("description", ""),
            content=data.get("content", ""),
            source=data.get("source", ""),
            timestamp=datetime.fromisoformat(data.get("timestamp", datetime.now(timezone.utc).isoformat())),
            tags=data.get("tags", []),
        )


@dataclass(frozen=True)
class EvidenceSection:
    """Immutable evidence section.

    Contains evidence for a report section.

    Attributes:
        section_id: Section identifier.
        title: Section title.
        entries: Evidence entries.
        summary: Section summary.
    """

    section_id: str = ""
    title: str = ""
    entries: list[EvidenceEntry] = field(default_factory=list)
    summary: str = ""

    @property
    def entry_count(self) -> int:
        """Get entry count."""
        return len(self.entries)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "section_id": self.section_id,
            "title": self.title,
            "entries": [e.to_dict() for e in self.entries],
            "summary": self.summary,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EvidenceSection:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            EvidenceSection instance.
        """
        return cls(
            section_id=data.get("section_id", ""),
            title=data.get("title", ""),
            entries=[EvidenceEntry.from_dict(e) for e in data.get("entries", [])],
            summary=data.get("summary", ""),
        )
