"""Data Transfer Objects (DTOs) for Sentinel SIEM.

Immutable DTOs for data transfer between layers.
No infrastructure dependencies.

Example:
    @dataclass(frozen=True)
    class AssessmentDTO(DTO):
        id: str
        name: str
        status: str
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class DTO:
    """Base class for Data Transfer Objects.

    DTOs are:
    - Immutable (frozen dataclass)
    - Used for data transfer between layers
    - Contain only serializable data
    - No business logic
    """

    def to_dict(self) -> dict[str, Any]:
        """Convert DTO to dictionary.

        Returns:
            Dictionary representation of the DTO.
        """
        result = {}
        for key, value in self.__dict__.items():
            if isinstance(value, datetime):
                result[key] = value.isoformat()
            elif isinstance(value, DTO):
                result[key] = value.to_dict()
            elif isinstance(value, list):
                result[key] = [
                    item.to_dict() if isinstance(item, DTO) else item
                    for item in value
                ]
            else:
                result[key] = value
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DTO:
        """Create DTO from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            A new DTO instance.
        """
        return cls(**data)


@dataclass(frozen=True)
class PaginationDTO(DTO):
    """Pagination metadata DTO."""

    page: int = 1
    page_size: int = 20
    total_items: int = 0
    total_pages: int = 0

    @property
    def has_next(self) -> bool:
        return self.page < self.total_pages

    @property
    def has_previous(self) -> bool:
        return self.page > 1


@dataclass(frozen=True)
class PagedResultDTO(DTO):
    """Paged result container DTO."""

    items: list[Any] = field(default_factory=list)
    pagination: PaginationDTO = field(default_factory=PaginationDTO)

    @property
    def items(self) -> list[Any]:
        return self._items

    @property
    def pagination(self) -> PaginationDTO:
        return self._pagination


@dataclass(frozen=True)
class ErrorDTO(DTO):
    """Error information DTO."""

    code: str = ""
    message: str = ""
    details: dict[str, Any] | None = None


@dataclass(frozen=True)
class ValidationResultDTO(DTO):
    """Validation result DTO."""

    is_valid: bool = True
    errors: dict[str, list[str]] = field(default_factory=dict)

    @property
    def error_count(self) -> int:
        return sum(len(errors) for errors in self.errors.values())
