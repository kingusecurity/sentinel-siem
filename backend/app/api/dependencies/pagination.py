"""Pagination Dependencies for Sentinel SIEM.

Provides pagination parameter dependencies.
"""

from __future__ import annotations

from fastapi import Query

from app.api.pagination import (
    OffsetPaginationParams,
    CursorPaginationParams,
)
from app.api.constants import DEFAULT_PAGE, DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE


def get_pagination_params(
    page: int = Query(
        default=DEFAULT_PAGE,
        ge=1,
        description="Page number (1-indexed)",
    ),
    page_size: int = Query(
        default=DEFAULT_PAGE_SIZE,
        ge=1,
        le=MAX_PAGE_SIZE,
        description="Items per page",
    ),
) -> OffsetPaginationParams:
    """Get offset pagination parameters.

    Args:
        page: Page number.
        page_size: Items per page.

    Returns:
        Pagination parameters.
    """
    return OffsetPaginationParams(page=page, page_size=page_size)


def get_cursor_pagination_params(
    cursor: str | None = Query(
        default=None,
        description="Cursor for next page",
    ),
    page_size: int = Query(
        default=DEFAULT_PAGE_SIZE,
        ge=1,
        le=MAX_PAGE_SIZE,
        description="Items per page",
    ),
    direction: str = Query(
        default="next",
        description="Pagination direction: next or prev",
    ),
) -> CursorPaginationParams:
    """Get cursor pagination parameters.

    Args:
        cursor: Cursor for next page.
        page_size: Items per page.
        direction: Pagination direction.

    Returns:
        Cursor pagination parameters.
    """
    return CursorPaginationParams(
        cursor=cursor,
        page_size=page_size,
        direction=direction,
    )
