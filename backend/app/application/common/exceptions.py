"""Application Layer exceptions for Sentinel SIEM.

Exception hierarchy for application layer errors.
No infrastructure dependencies.
"""

from __future__ import annotations

from typing import Any


class ApplicationError(Exception):
    """Base class for application layer errors."""

    def __init__(self, message: str = "Application error occurred") -> None:
        self.message = message
        super().__init__(self.message)


class CommandError(ApplicationError):
    """Raised when a command execution fails."""

    def __init__(self, command_name: str, message: str) -> None:
        self.command_name = command_name
        self.message = f"Command '{command_name}' failed: {message}"
        super().__init__(self.message)


class QueryError(ApplicationError):
    """Raised when a query execution fails."""

    def __init__(self, query_name: str, message: str) -> None:
        self.query_name = query_name
        self.message = f"Query '{query_name}' failed: {message}"
        super().__init__(self.message)


class ValidationError(ApplicationError):
    """Raised when validation fails."""

    def __init__(self, errors: dict[str, list[str]]) -> None:
        self.errors = errors
        self.message = f"Validation failed: {errors}"
        super().__init__(self.message)


class AuthorizationError(ApplicationError):
    """Raised when authorization fails."""

    def __init__(self, resource: str, action: str) -> None:
        self.resource = resource
        self.action = action
        self.message = f"Authorization failed: {action} on {resource}"
        super().__init__(self.message)


class NotFoundError(ApplicationError):
    """Raised when a resource is not found."""

    def __init__(self, resource_type: str, resource_id: str) -> None:
        self.resource_type = resource_type
        self.resource_id = resource_id
        self.message = f"{resource_type} with id '{resource_id}' not found"
        super().__init__(self.message)


class ConcurrencyError(ApplicationError):
    """Raised when a concurrent modification is detected."""

    def __init__(self, resource_type: str, resource_id: str) -> None:
        self.resource_type = resource_type
        self.resource_id = resource_id
        self.message = f"Concurrent modification detected for {resource_type} '{resource_id}'"
        super().__init__(self.message)


class TransactionError(ApplicationError):
    """Raised when a transaction operation fails."""

    def __init__(self, operation: str, message: str) -> None:
        self.operation = operation
        self.message = f"Transaction '{operation}' failed: {message}"
        super().__init__(self.message)


class PipelineError(ApplicationError):
    """Raised when a pipeline behavior fails."""

    def __init__(self, behavior: str, message: str) -> None:
        self.behavior = behavior
        self.message = f"Pipeline behavior '{behavior}' failed: {message}"
        super().__init__(self.message)


class MediatorError(ApplicationError):
    """Raised when mediator dispatch fails."""

    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(self.message)


class PortError(ApplicationError):
    """Raised when a port operation fails."""

    def __init__(self, port_name: str, message: str) -> None:
        self.port_name = port_name
        self.message = f"Port '{port_name}' error: {message}"
        super().__init__(self.message)
