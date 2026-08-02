"""Request Context Dependency for Sentinel SIEM.

Provides request-scoped context information.
"""

from __future__ import annotations

from typing import Any
from dataclasses import dataclass

from fastapi import Depends, Request


@dataclass
class RequestContext:
    """Request-scoped context."""

    request_id: str | None = None
    correlation_id: str | None = None
    user: dict[str, Any] | None = None
    organization_id: str | None = None

    @property
    def is_authenticated(self) -> bool:
        """Check if user is authenticated."""
        return self.user is not None

    @property
    def user_id(self) -> str | None:
        """Get current user ID."""
        if self.user:
            return self.user.get("id")
        return None


async def get_request_context(
    request: Request,
) -> RequestContext:
    """Get request context.

    Extracts request-scoped information from the FastAPI request.

    Args:
        request: FastAPI request.

    Returns:
        Request context.
    """
    request_id = getattr(request.state, "request_id", None)
    correlation_id = getattr(request.state, "correlation_id", None)
    user = getattr(request.state, "user", None)

    return RequestContext(
        request_id=request_id,
        correlation_id=correlation_id,
        user=user,
        organization_id=user.get("organization_id") if user else None,
    )
