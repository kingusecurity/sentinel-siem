"""Aggregate Root base class for Sentinel SIEM.

Aggregate roots are the consistency boundaries of the domain.
All modifications to the aggregate go through the root.

Example:
    assessment = Assessment.create(name="Quarterly Audit")
    assessment.add_finding(finding)
    assessment.complete()
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.domain.common.entity import Entity
from app.domain.common.domain_event import DomainEvent


@dataclass
class AggregateRoot(Entity):
    """Base class for aggregate roots.

    Aggregate roots are:
    - The only entry point for modifications
    - Enforce invariants within the aggregate
    - Collect domain events from all child entities
    - Control transaction boundaries

    Example:
        class Assessment(AggregateRoot):
            id: AssessmentId
            findings: list[Finding]
    """

    _version: int = field(default=0, repr=False)

    @property
    def version(self) -> int:
        """Get the aggregate version for optimistic concurrency."""
        return self._version

    def increment_version(self) -> None:
        """Increment the version number."""
        self._version += 1

    def collect_events(self) -> list[DomainEvent]:
        """Collect all domain events from the aggregate.

        Gathers events from the root and all child entities.

        Returns:
            List of all pending domain events.
        """
        events = list(self._domain_events)
        self._domain_events.clear()
        return events

    def _validate_invariant(self, condition: bool, message: str) -> None:
        """Validate an aggregate invariant.

        Args:
            condition: The condition to check.
            message: Error message if condition is False.

        Raises:
            AggregateError: If the condition is False.
        """
        if not condition:
            from app.domain.common.exceptions import AggregateError
            raise AggregateError(message)
