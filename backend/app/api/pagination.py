"""API Pagination for Sentinel SIEM.

Offset and cursor-based pagination support.
"""

from __future__ import annotations

from typing import Any, Generic, TypeVar
from dataclasses import dataclass

from pydantic import BaseModel, Field, field_validator

from app.api.constants import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, DEFAULT_PAGE

T = TypeVar("T")


class OffsetPaginationParams(BaseModel):
    """Offset pagination query parameters."""

    page: int = Field(
        default=DEFAULT_PAGE,
        ge=1,
        description="Page number (1-indexed)",
    )
    page_size: int = Field(
        default=DEFAULT_PAGE_SIZE,
        ge=1,
        le=MAX_PAGE_SIZE,
        description="Items per page",
    )

    @property
    def offset(self) -> int:
        """Calculate offset for database queries."""
        return (self.page - 1) * self.page_size

    @property
    def limit(self) -> int:
        """Get limit for database queries."""
        return self.page_size


class CursorPaginationParams(BaseModel):
    """Cursor pagination query parameters."""

    cursor: str | None = Field(
        default=None,
        description="Cursor for next page",
    )
    page_size: int = Field(
        default=DEFAULT_PAGE_SIZE,
        ge=1,
        le=MAX_PAGE_SIZE,
        description="Items per page",
    )
    direction: str = Field(
        default="next",
        description="Pagination direction: next or prev",
    )

    @field_validator("direction")
    @classmethod
    def validate_direction(cls, v: str) -> str:
        """Validate direction value."""
        if v not in ("next", "prev"):
            raise ValueError("Direction must be 'next' or 'prev'")
        return v


class PaginationMeta(BaseModel):
    """Pagination metadata."""

    total_count: int = Field(
        description="Total number of items",
    )
    page_count: int = Field(
        description="Number of pages",
    )
    page: int | None = Field(
        default=None,
        description="Current page number",
    )
    page_size: int = Field(
        description="Items per page",
    )
    has_next: bool = Field(
        description="Has next page",
    )
    has_prev: bool = Field(
        description="Has previous page",
    )


class CursorPaginationMeta(BaseModel):
    """Cursor pagination metadata."""

    next_cursor: str | None = Field(
        default=None,
        description="Cursor for next page",
    )
    prev_cursor: str | None = Field(
        default=None,
        description="Cursor for previous page",
    )
    page_size: int = Field(
        description="Items per page",
    )
    has_next: bool = Field(
        description="Has next page",
    )
    has_prev: bool = Field(
        description="Has previous page",
    )


class PaginationLinks(BaseModel):
    """Pagination links."""

    self_url: str = Field(alias="self")
    first: str | None = None
    last: str | None = None
    next_url: str | None = Field(default=None, alias="next")
    prev: str | None = None

    model_config = {"populate_by_name": True}


def create_offset_pagination_meta(
    total_count: int,
    page: int,
    page_size: int,
) -> PaginationMeta:
    """Create offset pagination metadata.

    Args:
        total_count: Total number of items.
        page: Current page number.
        page_size: Items per page.

    Returns:
        Pagination metadata.
    """
    page_count = (total_count + page_size - 1) // page_size

    return PaginationMeta(
        total_count=total_count,
        page_count=page_count,
        page=page,
        page_size=page_size,
        has_next=page < page_count,
        has_prev=page > 1,
    )


def create_cursor_pagination_meta(
    next_cursor: str | None,
    prev_cursor: str | None,
    page_size: int,
    has_more: bool,
) -> CursorPaginationMeta:
    """Create cursor pagination metadata.

    Args:
        next_cursor: Next page cursor.
        prev_cursor: Previous page cursor.
        page_size: Items per page.
        has_more: Has more items.

    Returns:
        Cursor pagination metadata.
    """
    return CursorPaginationMeta(
        next_cursor=next_cursor,
        prev_cursor=prev_cursor,
        page_size=page_size,
        has_next=has_more,
        has_prev=prev_cursor is not None,
    )


def create_pagination_links(
    base_url: str,
    page: int,
    page_size: int,
    total_count: int,
) -> PaginationLinks:
    """Create pagination links.

    Args:
        base_url: Base URL for the endpoint.
        page: Current page number.
        page_size: Items per page.
        total_count: Total number of items.

    Returns:
        Pagination links.
    """
    page_count = (total_count + page_size - 1) // page_size

    self_url = f"{base_url}?page={page}&page_size={page_size}"
    first_url = f"{base_url}?page=1&page_size={page_size}"
    last_url = f"{base_url}?page={page_count}&page_size={page_size}"

    next_url = None
    if page < page_count:
        next_url = f"{base_url}?page={page + 1}&page_size={page_size}"

    prev_url = None
    if page > 1:
        prev_url = f"{base_url}?page={page - 1}&page_size={page_size}"

    return PaginationLinks(
        self=self_url,
        first=first_url,
        last=last_url,
        next=next_url,
        prev=prev_url,
    )
