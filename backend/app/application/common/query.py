"""Query base class for Sentinel SIEM.

Immutable queries that represent read-only operations.
Part of the CQRS pattern.

Example:
    @dataclass(frozen=True)
    class GetAssessmentByIdQuery(Query[AssessmentDTO]):
        assessment_id: str
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Generic, TypeVar

T = TypeVar("T")


@dataclass(frozen=True)
class Query(Generic[T]):
    """Base class for queries.

    Queries are:
    - Immutable (frozen dataclass)
    - Contain only filtering/pagination data
    - Represent read-only operations
    - Have a unique query ID

    Type Parameters:
        T: The return type of the query handler.
    """

    query_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: dict[str, Any] = field(default_factory=dict)
    user_id: str | None = None
    correlation_id: str | None = None

    def __str__(self) -> str:
        """Human-readable query representation."""
        attrs = ", ".join(
            f"{k}={v!r}"
            for k, v in self.__dict__.items()
            if k not in ("query_id", "timestamp", "metadata")
        )
        return f"{self.__class__.__name__}({attrs})"

    def __repr__(self) -> str:
        """Developer-friendly query representation."""
        return self.__str__()
