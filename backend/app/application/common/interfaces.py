"""Application layer interfaces for Sentinel SIEM.

Base interfaces for application layer components.
No infrastructure dependencies.

Example:
    class IUseCase(Protocol[C, T]):
        async def execute(self, command: C) -> T: ...
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class IIdentifiable(Protocol):
    """Interface for objects with an ID."""

    @property
    def id(self) -> str: ...


@runtime_checkable
class IAuditable(Protocol):
    """Interface for objects with audit fields."""

    @property
    def created_at(self) -> Any: ...

    @property
    def updated_at(self) -> Any: ...


@runtime_checkable
class ISoftDeletable(Protocol):
    """Interface for objects that support soft delete."""

    @property
    def is_deleted(self) -> bool: ...

    @property
    def deleted_at(self) -> Any | None: ...


@runtime_checkable
class IVersioned(Protocol):
    """Interface for objects with version tracking."""

    @property
    def version(self) -> int: ...


class IValidatable(ABC):
    """Interface for objects that can be validated."""

    @abstractmethod
    def validate(self) -> list[str]:
        """Validate the object.

        Returns:
            List of validation errors (empty if valid).
        """
        ...

    @property
    def is_valid(self) -> bool:
        """Check if the object is valid."""
        return len(self.validate()) == 0


class IConvertible(ABC):
    """Interface for objects that can be converted to dict."""

    @abstractmethod
    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        ...

    @classmethod
    @abstractmethod
    def from_dict(cls, data: dict[str, Any]) -> Any:
        """Create from dictionary."""
        ...
