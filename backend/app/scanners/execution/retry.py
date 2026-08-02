"""Retry for Sentinel SIEM.

Execution retry logic.
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable

import structlog

from app.scanners.core.execution import ScannerExecution, ExecutionState

logger = structlog.get_logger()


class RetryPolicy:
    """Retry policy."""

    def __init__(
        self,
        max_retries: int = 3,
        base_delay_seconds: float = 1.0,
        max_delay_seconds: float = 60.0,
        exponential_backoff: bool = True,
        retryable_errors: list[str] | None = None,
    ) -> None:
        """Initialize retry policy.

        Args:
            max_retries: Maximum retry attempts.
            base_delay_seconds: Base delay between retries.
            max_delay_seconds: Maximum delay.
            exponential_backoff: Use exponential backoff.
            retryable_errors: List of retryable error codes.
        """
        self.max_retries = max_retries
        self.base_delay_seconds = base_delay_seconds
        self.max_delay_seconds = max_delay_seconds
        self.exponential_backoff = exponential_backoff
        self.retryable_errors = retryable_errors or []

    def should_retry(self, execution: ScannerExecution) -> bool:
        """Check if execution should be retried.

        Args:
            execution: Execution.

        Returns:
            True if should retry.
        """
        if not execution.can_retry:
            return False

        # Check if error is retryable
        if execution.error_code and self.retryable_errors:
            if execution.error_code not in self.retryable_errors:
                return False

        return True

    def get_delay(self, retry_count: int) -> float:
        """Get delay before retry.

        Args:
            retry_count: Current retry count.

        Returns:
            Delay in seconds.
        """
        if self.exponential_backoff:
            delay = self.base_delay_seconds * (2 ** retry_count)
        else:
            delay = self.base_delay_seconds

        return min(delay, self.max_delay_seconds)


class RetryManager:
    """Retry manager.

    Manages execution retries.

    Example:
        manager = RetryManager(policy)
        await manager.retry(execution, retry_func)
    """

    def __init__(self, policy: RetryPolicy | None = None) -> None:
        """Initialize retry manager.

        Args:
            policy: Retry policy.
        """
        self._policy = policy or RetryPolicy()
        self._retry_counts: dict[str, int] = {}

    @property
    def policy(self) -> RetryPolicy:
        """Get retry policy."""
        return self._policy

    async def retry(
        self,
        execution: ScannerExecution,
        retry_func: Callable[..., Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        """Execute with retry.

        Args:
            execution: Execution.
            retry_func: Function to retry.
            *args: Positional arguments.
            **kwargs: Keyword arguments.

        Returns:
            Function result.

        Raises:
            Exception: If all retries fail.
        """
        last_error = None

        while self._policy.should_retry(execution):
            try:
                # Wait before retry
                delay = self._policy.get_delay(execution.retry_count)
                if delay > 0:
                    await asyncio.sleep(delay)

                # Execute
                result = await retry_func(*args, **kwargs)
                return result

            except Exception as e:
                last_error = e
                execution.retry()

                logger.warning(
                    "execution_retry",
                    execution_id=execution.execution_id,
                    retry_count=execution.retry_count,
                    error=str(e),
                )

        raise last_error or RuntimeError("Retry failed")

    def reset(self, execution_id: str) -> None:
        """Reset retry count.

        Args:
            execution_id: Execution ID.
        """
        self._retry_counts.pop(execution_id, None)

    def get_retry_count(self, execution_id: str) -> int:
        """Get retry count.

        Args:
            execution_id: Execution ID.

        Returns:
            Retry count.
        """
        return self._retry_counts.get(execution_id, 0)
