"""Entity base class for Sentinel SIEM.

Entities have identity and lifecycle. They are mutable but
tracked by their unique identifier.

Example:
    asset = Asset.create(hostname="web-server-01")
    same_asset = Asset(asset.id)
    assert asset == same_asset
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.domain.common.identifier import Identifier
from app.domain.common.domain_event import DomainEvent


@dataclass
class Entity:
    """Base class for domain entities.

    Entities are:
    - Identified by a unique ID
    - Mutable (can change state)
    - Tracked by identity, not attributes
    - Raise domain events on state changes

    Example:
        class Assessment(Entity):
            id: AssessmentId
            name: str
    """

    id: Identifier = field(default_factory=lambda: Identifier.generate())
    _domain_events: list[DomainEvent] = field(default_factory=list, repr=False)

    def __eq__(self, other: Any) -> bool:
        """Equality based on identity."""
        if other is None:
            return False
        if not isinstance(other, Entity):
            return NotImplemented
        return self.id == other.id

    def __hash__(self) -> int:
        """Hash based on identity."""
        return hash(self.id)

    def add_event(self, event: DomainEvent) -> None:
        """Add a domain event to be published.

        Args:
            event: The domain event to add.
        """
        self._domain_events.append(event)

    def clear_events(self) -> list[DomainEvent]:
        """Clear and return all pending domain events.

        Returns:
            List of domain events that were pending.
        """
        events = list(self._domain_events)
        self._domain_events.clear()
        return events

    @property
    def domain_events(self) -> list[DomainEvent]:
        """Get pending domain events."""
        return list(self._domain_events)
