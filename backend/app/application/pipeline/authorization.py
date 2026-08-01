"""Authorization Pipeline for Sentinel SIEM.

Pipeline behavior for authorization checks.
No infrastructure dependencies.

Example:
    pipeline = AuthorizationPipeline(authorization_service)
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Callable

from app.application.pipeline.validation import IPipelineBehavior


class IAuthorizationService(ABC):
    """Interface for authorization service."""

    @abstractmethod
    async def authorize(
        self,
        user_id: str,
        resource: str,
        action: str,
    ) -> bool:
        """Check if user is authorized.

        Args:
            user_id: The user ID.
            resource: The resource to access.
            action: The action to perform.

        Returns:
            True if authorized.
        """
        ...


class AuthorizationPipeline(IPipelineBehavior):
    """Pipeline behavior for authorization.

    Checks if the user is authorized to perform the action
    before passing to the next handler.
    """

    def __init__(self, authorization_service: IAuthorizationService) -> None:
        """Initialize the pipeline.

        Args:
            authorization_service: The authorization service.
        """
        self._authorization_service = authorization_service

    async def handle(
        self,
        request: Any,
        next_handler: Callable[..., Any],
    ) -> Any:
        """Handle the request with authorization check."""
        # Extract user ID from request
        user_id = getattr(request, "user_id", None)

        if user_id:
            # Determine resource and action from request type
            resource = type(request).__name__
            action = "execute"

            # Check authorization
            is_authorized = await self._authorization_service.authorize(
                user_id, resource, action
            )

            if not is_authorized:
                from app.application.common.exceptions import AuthorizationError
                raise AuthorizationError(resource, action)

        # Continue to next handler
        return await next_handler(request)
