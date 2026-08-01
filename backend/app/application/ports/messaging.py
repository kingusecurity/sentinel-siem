"""Messaging Ports for Sentinel SIEM.

Interfaces for message publishing and consumption.
No infrastructure dependencies.

Example:
    class MessagePublisherPort(ABC):
        @abstractmethod
        async def publish(self, message: dict) -> None: ...
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Callable


class MessagePublisherPort(ABC):
    """Port for publishing messages."""

    @abstractmethod
    async def publish(self, topic: str, message: dict[str, Any]) -> None:
        """Publish a message to a topic.

        Args:
            topic: The message topic.
            message: The message payload.
        """
        ...

    @abstractmethod
    async def publish_batch(self, topic: str, messages: list[dict[str, Any]]) -> None:
        """Publish multiple messages.

        Args:
            topic: The message topic.
            messages: List of message payloads.
        """
        ...


class MessageConsumerPort(ABC):
    """Port for consuming messages."""

    @abstractmethod
    async def subscribe(self, topic: str, handler: Callable) -> None:
        """Subscribe to a topic.

        Args:
            topic: The message topic.
            handler: The message handler function.
        """
        ...

    @abstractmethod
    async def unsubscribe(self, topic: str) -> None:
        """Unsubscribe from a topic.

        Args:
            topic: The message topic.
        """
        ...

    @abstractmethod
    async def start(self) -> None:
        """Start consuming messages."""
        ...

    @abstractmethod
    async def stop(self) -> None:
        """Stop consuming messages."""
        ...


class MessageBrokerPort(ABC):
    """Combined publisher and consumer port."""

    @abstractmethod
    async def publish(self, topic: str, message: dict[str, Any]) -> None:
        """Publish a message."""
        ...

    @abstractmethod
    async def subscribe(self, topic: str, handler: Callable) -> None:
        """Subscribe to a topic."""
        ...

    @abstractmethod
    async def start(self) -> None:
        """Start the broker."""
        ...

    @abstractmethod
    async def stop(self) -> None:
        """Stop the broker."""
        ...
