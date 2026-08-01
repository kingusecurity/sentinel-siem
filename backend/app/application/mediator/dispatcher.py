"""Dispatcher interface for Sentinel SIEM.

Interface for dispatching messages to handlers.

Example:
    dispatcher = Dispatcher(registry)
    result = await dispatcher.dispatch(command)
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class IDispatcher(ABC):
    """Interface for message dispatching."""

    @abstractmethod
    async def dispatch(self, message: Any) -> Any:
        """Dispatch a message to its handler.

        Args:
            message: The message to dispatch.

        Returns:
            The handler result.
        """
        ...

    @abstractmethod
    async def dispatch_all(self, messages: list[Any]) -> list[Any]:
        """Dispatch multiple messages.

        Args:
            messages: List of messages to dispatch.

        Returns:
            List of handler results.
        """
        ...
