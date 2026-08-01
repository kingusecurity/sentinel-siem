"""Exception recovery handlers for Sentinel SIEM.

Provides interfaces for recovery strategies: retry, circuit breaker,
fallback, and dead letter queue. No implementations — only
abstractions for future use.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from app.core.exceptions.base import SentinelException


@dataclass(frozen=True)
class RetryPolicy:
    """Configuration for retry strategies.

    Attributes:
        max_retries: Maximum number of retry attempts.
        delay_seconds: Initial delay between retries.
        backoff_multiplier: Multiplier for exponential backoff.
        max_delay_seconds: Maximum delay between retries.
        retry_on: Exception types to retry on.
    """

    max_retries: int = 3
    delay_seconds: float = 1.0
    backoff_multiplier: float = 2.0
    max_delay_seconds: float = 60.0
    retry_on: tuple[type[Exception], ...] = (SentinelException,)


class RecoveryStrategy(ABC):
    """Abstract base class for recovery strategies.

    Recovery strategies define how the system responds to
    exceptions. They are used by the exception handling
    framework to select appropriate recovery actions.
    """

    @abstractmethod
    def can_recover(self, exc: SentinelException) -> bool:
        """Determine if this strategy can recover from the exception.

        Args:
            exc: The exception to analyze.

        Returns:
            True if recovery is possible.
        """

    @abstractmethod
    def recover(self, exc: SentinelException) -> Any:
        """Attempt to recover from the exception.

        Args:
            exc: The exception to recover from.

        Returns:
            The recovery result (type depends on strategy).
        """


class RetryStrategy(RecoveryStrategy):
    """EXTENSION POINT — Retry recovery strategy.

    Not implemented. When integrating:
    1. Implement retry logic with exponential backoff
    2. Support configurable max retries and delay
    3. Respect the exception's retryable flag
    4. Emit retry metrics for observability
    """

    def __init__(self, policy: RetryPolicy | None = None) -> None:
        self._policy = policy or RetryPolicy()

    def can_recover(self, exc: SentinelException) -> bool:
        """Check if the exception is retryable."""
        return exc.retryable

    def recover(self, exc: SentinelException) -> Any:
        raise NotImplementedError("Retry strategy not yet implemented")


class CircuitBreakerStrategy(RecoveryStrategy):
    """EXTENSION POINT — Circuit breaker recovery strategy.

    Not implemented. When integrating:
    1. Track failure counts per service/operation
    2. Open circuit after threshold breaches
    3. Half-open after cooldown period
    4. Integrate with Prometheus metrics
    """

    def can_recover(self, exc: SentinelException) -> bool:
        return exc.retryable

    def recover(self, exc: SentinelException) -> Any:
        raise NotImplementedError("Circuit breaker strategy not yet implemented")


class FallbackStrategy(RecoveryStrategy):
    """EXTENSION POINT — Fallback recovery strategy.

    Not implemented. When integrating:
    1. Define fallback responses per operation
    2. Support cached responses
    3. Support degraded functionality modes
    4. Log fallback activations for observability
    """

    def __init__(self, fallback_value: Any = None) -> None:
        self._fallback_value = fallback_value

    def can_recover(self, exc: SentinelException) -> bool:
        return True

    def recover(self, exc: SentinelException) -> Any:
        raise NotImplementedError("Fallback strategy not yet implemented")


class DeadLetterQueueStrategy(RecoveryStrategy):
    """EXTENSION POINT — Dead letter queue strategy.

    Not implemented. When integrating:
    1. Publish failed messages to DLQ
    2. Track DLQ depth and age
    3. Support DLQ replay and reprocessing
    4. Alert on DLQ growth
    """

    def can_recover(self, exc: SentinelException) -> bool:
        return exc.retryable

    def recover(self, exc: SentinelException) -> Any:
        raise NotImplementedError("DLQ strategy not yet implemented")


# ── Recovery Chain ────────────────────────────────────────

class RecoveryChain:
    """Chain of recovery strategies tried in order.

    Strategies are tried in registration order. The first
    strategy that can recover determines the recovery action.

    Example:
        chain = RecoveryChain()
        chain.add(RetryStrategy())
        chain.add(FallbackStrategy(fallback_value=default))

        result = chain.recover(exc)
    """

    def __init__(self) -> None:
        self._strategies: list[RecoveryStrategy] = []

    def add(self, strategy: RecoveryStrategy) -> RecoveryChain:
        """Add a strategy to the chain.

        Args:
            strategy: The recovery strategy to add.

        Returns:
            self (for chaining).
        """
        self._strategies.append(strategy)
        return self

    def can_recover(self, exc: SentinelException) -> bool:
        """Check if any strategy can recover."""
        return any(s.can_recover(exc) for s in self._strategies)

    def recover(self, exc: SentinelException) -> Any:
        """Attempt recovery using the first matching strategy."""
        for strategy in self._strategies:
            if strategy.can_recover(exc):
                return strategy.recover(exc)
        raise exc

    @property
    def strategies(self) -> list[RecoveryStrategy]:
        """Return the list of strategies."""
        return list(self._strategies)
