"""Command Handler interface for Sentinel SIEM.

Base interface for command handlers that process state-changing operations.

Example:
    class CreateAssessmentHandler(CommandHandler[CreateAssessmentCommand, str]):
        async def handle(self, command: CreateAssessmentCommand) -> str:
            # Implementation
            pass
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Generic, TypeVar

from app.application.common.command import Command

C = TypeVar("C", bound=Command)
T = TypeVar("T")


class CommandHandler(ABC, Generic[C, T]):
    """Base interface for command handlers.

    Command handlers:
    - Process a single command type
    - Return a result of type T
    - Are async-ready
    - Are registered with the mediator

    Type Parameters:
        C: The command type this handler processes.
        T: The return type of the handler.
    """

    @abstractmethod
    async def handle(self, command: C) -> T:
        """Handle the command.

        Args:
            command: The command to handle.

        Returns:
            The result of handling the command.
        """
        ...


class ICommandHandler(CommandHandler[C, T]):
    """Alias for CommandHandler for consistency."""
    pass
