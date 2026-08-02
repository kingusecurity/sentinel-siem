"""Unit of Work Dependency for Sentinel SIEM.

Provides unit of work instances for request-scoped transactions.
"""

from __future__ import annotations

from typing import AsyncGenerator, Any

from fastapi import Depends

from app.api.dependencies.container import get_container


async def get_unit_of_work() -> AsyncGenerator[Any, None]:
    """Get unit of work instance.

    Creates a request-scoped unit of work for transaction management.

    Yields:
        Unit of work instance.
    """
    container = get_container()

    # TODO: Get from infrastructure layer
    # unit_of_work = container.resolve("unit_of_work")
    # async with unit_of_work:
    #     yield unit_of_work

    # Placeholder
    yield None
