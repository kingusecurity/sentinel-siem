"""Appendix Model for Sentinel SIEM Reporting Engine.

Report appendix definitions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Appendix:
    """Immutable appendix.

    Contains appendix data for reports.

    Attributes:
        appendix_id: Appendix identifier.
        title: Appendix title.
        content: Appendix content.
        appendix_type: Appendix type.
        order: Appendix order.
        metadata: Appendix metadata.
    """

    appendix_id: str = ""
    title: str = ""
    content: str = ""
    appendix_type: str = "text"
    order: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "appendix_id": self.appendix_id,
            "title": self.title,
            "content": self.content,
            "appendix_type": self.appendix_type,
            "order": self.order,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Appendix:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            Appendix instance.
        """
        return cls(
            appendix_id=data.get("appendix_id", ""),
            title=data.get("title", ""),
            content=data.get("content", ""),
            appendix_type=data.get("appendix_type", "text"),
            order=data.get("order", 0),
            metadata=data.get("metadata", {}),
        )


@dataclass(frozen=True)
class AppendixSection:
    """Immutable appendix section.

    Contains multiple appendices.

    Attributes:
        appendices: List of appendices.
        title: Section title.
    """

    appendices: list[Appendix] = field(default_factory=list)
    title: str = "Appendices"

    @property
    def appendix_count(self) -> int:
        """Get appendix count."""
        return len(self.appendices)

    def get_appendix(self, appendix_id: str) -> Appendix | None:
        """Get appendix by ID.

        Args:
            appendix_id: Appendix identifier.

        Returns:
            Appendix or None.
        """
        for appendix in self.appendices:
            if appendix.appendix_id == appendix_id:
                return appendix
        return None

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "title": self.title,
            "appendices": [a.to_dict() for a in self.appendices],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AppendixSection:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            AppendixSection instance.
        """
        return cls(
            title=data.get("title", "Appendices"),
            appendices=[Appendix.from_dict(a) for a in data.get("appendices", [])],
        )
