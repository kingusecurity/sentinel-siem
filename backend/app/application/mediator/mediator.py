"""Mediator interface for Sentinel SIEM.

Interface for the Mediator pattern that decouples senders from handlers.

Example:
    mediator = Mediator()
    mediator.register_handler(CreateAssessmentCommand, CreateAssessmentHandler)
    result = await mediator.send(CreateAssessmentCommand(name="Test"))
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, TypeVar

from app.application.common.command import Command
from app.application.common.query import Query
from app.application.common.domain_event import DomainEvent

C = TypeVar("C", bound=Command)
Q = TypeVar("Q", bound=Query)
E = TypeVar("E", bound=DomainEvent)


class IMediator(ABC):
    """Interface for the Mediator pattern.

    The Mediator:
    - Decouples command/query senders from handlers
    - Supports pipeline behaviors (validation, logging, etc.)
    - Manages handler registration
    - Dispatches commands, queries, and events
    """

    @abstractmethod
    async def send(self, command: C) -> Any:
        """Send a command.

        Args:
            command: The command to send.

        Returns:
            The command result.
        """
        ...

    @abstractmethod
    async def query(self, query: Q) -> Any:
        """Execute a query.

        Args:
            query: The query to execute.

        Returns:
            The query result.
        """
        ...

    @abstractmethod
    async def publish(self, event: E) -> None:
        """Publish a domain event.

        Args:
            event: The event to publish.
        """
        ...

    @abstractmethod
    def register_handler(
        self,
        message_type: type,
        handler_type: type,
    ) -> None:
        """Register a handler for a message type.

        Args:
            message_type: The message type.
            handler_type: The handler type.
        """
        ...

    @abstractmethod
    def register_pipeline(self, pipeline: Any) -> None:
        """Register a pipeline behavior.

        Args:
            pipeline: The pipeline behavior.
        """
        ...
