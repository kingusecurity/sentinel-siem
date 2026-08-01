"""Exception Pipeline for Sentinel SIEM.

Pipeline behavior for exception handling.
No infrastructure dependencies.

Example:
    pipeline = ExceptionPipeline()
"""

from __future__ import annotations

from typing import Any, Callable

from app.application.pipeline.validation import IPipelineBehavior
from app.application.common.exceptions import ApplicationError


class ExceptionPipeline(IPipelineBehavior):
    """Pipeline behavior for exception handling.

    Catches and transforms exceptions into application errors.
    """

    async def handle(
        self,
        request: Any,
        next_handler: Callable[..., Any],
    ) -> Any:
        """Handle the request with exception handling."""
        try:
            return await next_handler(request)

        except ApplicationError:
            # Re-raise application errors as-is
            raise

        except ValueError as e:
            # Transform validation errors
            raise ApplicationError(f"Validation error: {e}") from e

        except KeyError as e:
            # Transform not found errors
            raise ApplicationError(f"Resource not found: {e}") from e

        except Exception as e:
            # Transform unexpected errors
            raise ApplicationError(f"Unexpected error: {e}") from e
