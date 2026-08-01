"""Handler Registry for Sentinel SIEM.

Registry for managing handler registrations.

Example:
    registry = HandlerRegistry()
    registry.register(CreateAssessmentCommand, CreateAssessmentHandler)
    handler = registry.get_handler(CreateAssessmentCommand)
"""

from __future__ import annotations

from typing import Any


class HandlerRegistry:
    """Registry for managing handler registrations.

    The registry maps message types to their handler types
    and provides lookup functionality.
    """

    def __init__(self) -> None:
        """Initialize the registry."""
        self._handlers: dict[type, type] = {}
        self._pipelines: list[Any] = []

    def register(self, message_type: type, handler_type: type) -> None:
        """Register a handler for a message type.

        Args:
            message_type: The message type.
            handler_type: The handler type.
        """
        self._handlers[message_type] = handler_type

    def get_handler(self, message_type: type) -> type | None:
        """Get the handler type for a message type.

        Args:
            message_type: The message type.

        Returns:
            The handler type or None.
        """
        return self._handlers.get(message_type)

    def has_handler(self, message_type: type) -> bool:
        """Check if a handler is registered.

        Args:
            message_type: The message type.

        Returns:
            True if a handler is registered.
        """
        return message_type in self._handlers

    def unregister(self, message_type: type) -> None:
        """Unregister a handler.

        Args:
            message_type: The message type.
        """
        self._handlers.pop(message_type, None)

    def add_pipeline(self, pipeline: Any) -> None:
        """Add a pipeline behavior.

        Args:
            pipeline: The pipeline behavior.
        """
        self._pipelines.append(pipeline)

    def get_pipelines(self) -> list[Any]:
        """Get all registered pipelines.

        Returns:
            List of pipeline behaviors.
        """
        return list(self._pipelines)

    def clear(self) -> None:
        """Clear all registrations."""
        self._handlers.clear()
        self._pipelines.clear()

    @property
    def handler_count(self) -> int:
        """Get the number of registered handlers."""
        return len(self._handlers)

    @property
    def pipeline_count(self) -> int:
        """Get the number of registered pipelines."""
        return len(self._pipelines)
