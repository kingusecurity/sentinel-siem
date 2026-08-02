"""Common Pagination Schemas for Sentinel SIEM.

Pagination metadata and links.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class PaginationMeta(BaseModel):
    """Offset pagination metadata."""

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


class PaginatedResponse(BaseModel):
    """Paginated response wrapper."""

    items: list[Any] = Field(
        default_factory=list,
        description="List of items",
    )
    pagination: PaginationMeta = Field(
        description="Pagination metadata",
    )
    links: PaginationLinks | None = Field(
        default=None,
        description="Pagination links",
    )


class CursorPaginatedResponse(BaseModel):
    """Cursor paginated response wrapper."""

    items: list[Any] = Field(
        default_factory=list,
        description="List of items",
    )
    pagination: CursorPaginationMeta = Field(
        description="Cursor pagination metadata",
    )
