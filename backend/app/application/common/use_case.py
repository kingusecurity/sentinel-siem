"""Use Case base class for Sentinel SIEM.

Base class for application use cases that orchestrate business logic.

Example:
    class CreateAssessmentUseCase(UseCase[CreateAssessmentCommand, AssessmentDTO]):
        def __init__(self, assessment_service: AssessmentService):
            self._service = assessment_service

        async def execute(self, command: CreateAssessmentCommand) -> AssessmentDTO:
            return await self._service.create_assessment(command)
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Generic, TypeVar

from app.application.common.command import Command
from app.application.common.query import Query

C = TypeVar("C", bound=Command)
Q = TypeVar("Q", bound=Query)
T = TypeVar("T")


class UseCase(ABC, Generic[C, T]):
    """Base class for command use cases.

    Use cases orchestrate business logic by coordinating:
    - Domain entities
    - Repository ports
    - Domain services
    - Application events

    Type Parameters:
        C: The command type.
        T: The return type.
    """

    @abstractmethod
    async def execute(self, command: C) -> T:
        """Execute the use case.

        Args:
            command: The command to execute.

        Returns:
            The result of the use case.
        """
        ...


class QueryUseCase(ABC, Generic[Q, T]):
    """Base class for query use cases.

    Query use cases are read-only and return DTOs.

    Type Parameters:
        Q: The query type.
        T: The return type.
    """

    @abstractmethod
    async def execute(self, query: Q) -> T:
        """Execute the query.

        Args:
            query: The query to execute.

        Returns:
            The query result.
        """
        ...
