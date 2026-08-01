"""Pagination abstractions for Sentinel SIEM.

Immutable pagination parameters and results.
No infrastructure dependencies.

Example:
    params = PaginationParams(page=1, page_size=20)
    result = PagedResult(items=items, total=100, params=params)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar

T = TypeVar("T")


@dataclass(frozen=True)
class PaginationParams:
    """Pagination request parameters.

    Attributes:
        page: Page number (1-indexed).
        page_size: Number of items per page.
        sort_by: Field to sort by.
        sort_direction: Sort direction (asc/desc).
    """

    page: int = 1
    page_size: int = 20
    sort_by: str | None = None
    sort_direction: str = "asc"

    def __post_init__(self) -> None:
        """Validate pagination parameters."""
        if self.page < 1:
            raise ValueError("Page must be >= 1")
        if self.page_size < 1:
            raise ValueError("Page size must be >= 1")
        if self.page_size > 100:
            raise ValueError("Page size must be <= 100")
        if self.sort_direction not in ("asc", "desc"):
            raise ValueError("Sort direction must be 'asc' or 'desc'")

    @property
    def offset(self) -> int:
        """Calculate the offset for database queries."""
        return (self.page - 1) * self.page_size

    @property
    def limit(self) -> int:
        """Get the limit for database queries."""
        return self.page_size


@dataclass(frozen=True)
class PagedResult(Generic[T]):
    """Paged result container.

    Attributes:
        items: List of items on the current page.
        total: Total number of items.
        params: The pagination parameters used.
    """

    items: list[T] = field(default_factory=list)
    total: int = 0
    params: PaginationParams = field(default_factory=PaginationParams)

    @property
    def total_pages(self) -> int:
        """Calculate total number of pages."""
        if self.params.page_size == 0:
            return 0
        return -(-self.total // self.params.page_size)  # Ceiling division

    @property
    def has_next(self) -> bool:
        """Check if there is a next page."""
        return self.params.page < self.total_pages

    @property
    def has_previous(self) -> bool:
        """Check if there is a previous page."""
        return self.params.page > 1

    @property
    def current_page(self) -> int:
        return self.params.page

    @property
    def page_size(self) -> int:
        return self.params.page_size


@dataclass(frozen=True)
class CursorPaginationParams:
    """Cursor-based pagination parameters.

    Attributes:
        cursor: Opaque cursor string.
        limit: Number of items to return.
    """

    cursor: str | None = None
    limit: int = 20

    def __post_init__(self) -> None:
        if self.limit < 1:
            raise ValueError("Limit must be >= 1")
        if self.limit > 100:
            raise ValueError("Limit must be <= 100")


@dataclass(frozen=True)
class CursorPagedResult(Generic[T]):
    """Cursor-based paged result.

    Attributes:
        items: List of items.
        next_cursor: Cursor for next page.
        has_more: Whether more items exist.
    """

    items: list[T] = field(default_factory=list)
    next_cursor: str | None = None
    has_more: bool = False
