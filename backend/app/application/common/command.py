"""Command base class for Sentinel SIEM.

Immutable commands that represent state-changing operations.
Part of the CQRS pattern.

Example:
    @dataclass(frozen=True)
    class CreateAssessmentCommand(Command[AssessmentId]):
        name: str
        description: str = ""
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Generic, TypeVar

T = TypeVar("T")


@dataclass(frozen=True)
class Command(Generic[T]):
    """Base class for commands.

    Commands are:
    - Immutable (frozen dataclass)
    - Contain only data
    - Represent state-changing operations
    - Have a unique command ID

    Type Parameters:
        T: The return type of the command handler.
    """

    command_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: dict[str, Any] = field(default_factory=dict)
    user_id: str | None = None
    correlation_id: str | None = None
    causation_id: str | None = None

    def __str__(self) -> str:
        """Human-readable command representation."""
        attrs = ", ".join(
            f"{k}={v!r}"
            for k, v in self.__dict__.items()
            if k not in ("command_id", "timestamp", "metadata")
        )
        return f"{self.__class__.__name__}({attrs})"

    def __repr__(self) -> str:
        """Developer-friendly command representation."""
        return self.__str__()
