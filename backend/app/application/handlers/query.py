"""Query Handler interface for Sentinel SIEM.

Base interface for query handlers that process read-only operations.

Example:
    class GetAssessmentByIdHandler(QueryHandler[GetAssessmentByIdQuery, AssessmentDTO]):
        async def handle(self, query: GetAssessmentByIdQuery) -> AssessmentDTO:
            # Implementation
            pass
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Generic, TypeVar

from app.application.common.query import Query

Q = TypeVar("Q", bound=Query)
T = TypeVar("T")


class QueryHandler(ABC, Generic[Q, T]):
    """Base interface for query handlers.

    Query handlers:
    - Process a single query type
    - Return a result of type T
    - Are async-ready
    - Are registered with the mediator

    Type Parameters:
        Q: The query type this handler processes.
        T: The return type of the handler.
    """

    @abstractmethod
    async def handle(self, query: Q) -> T:
        """Handle the query.

        Args:
            query: The query to handle.

        Returns:
            The result of handling the query.
        """
        ...


class IQueryHandler(QueryHandler[Q, T]):
    """Alias for QueryHandler for consistency."""
    pass
