"""Pipeline Behavior interface for Sentinel SIEM.

Base interface for pipeline behaviors that form a middleware pipeline.

Example:
    class ValidationPipeline(IPipelineBehavior):
        async def handle(self, request, next_handler):
            # Validate before
            await self.validate(request)
            # Call next handler
            result = await next_handler(request)
            # Process after
            return result
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Callable, TypeVar

T = TypeVar("T")


class IPipelineBehavior(ABC):
    """Interface for pipeline behaviors.

    Pipeline behaviors:
    - Form a middleware pipeline
    - Can pre-process requests
    - Can post-process responses
    - Can short-circuit the pipeline
    - Are executed in order of registration

    Example:
        class LoggingPipeline(IPipelineBehavior):
            async def handle(self, request, next_handler):
                logger.info(f"Handling {type(request).__name__}")
                result = await next_handler(request)
                logger.info(f"Handled {type(request).__name__}")
                return result
    """

    @abstractmethod
    async def handle(
        self,
        request: Any,
        next_handler: Callable[..., Any],
    ) -> Any:
        """Handle the request.

        Args:
            request: The request object.
            next_handler: The next handler in the pipeline.

        Returns:
            The response.
        """
        ...
