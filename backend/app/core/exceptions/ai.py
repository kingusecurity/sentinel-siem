"""AI provider exceptions for Sentinel SIEM.

Exceptions representing AI/ML provider errors. These are raised
during model inference, provider communication, and AI pipeline
execution.
"""

from __future__ import annotations

from typing import Any

from app.core.exceptions.base import ErrorContext, SentinelException
from app.core.exceptions.codes import AIErrors
from app.core.exceptions.constants import Category, Severity


class AIException(SentinelException):
    """Base class for all AI provider exceptions."""

    def __init__(
        self,
        message: str,
        *,
        provider: str | None = None,
        model: str | None = None,
        error_code: str | None = None,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._provider = provider
        self._model = model
        super().__init__(
            message,
            error_code=error_code,
            user_message=user_message,
            severity=Severity.MEDIUM,
            category=Category.AI,
            context=context,
            cause=cause,
            **kwargs,
        )

    @property
    def provider(self) -> str | None:
        return self._provider

    @property
    def model(self) -> str | None:
        return self._model


class AIProviderUnavailableError(AIException):
    """Raised when an AI provider is unavailable."""

    def __init__(
        self,
        provider: str,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            f"AI provider '{provider}' is unavailable",
            provider=provider,
            error_code=AIErrors.PROVIDER_UNAVAILABLE.code,
            user_message=user_message or "The AI service is temporarily unavailable.",
            severity=Severity.HIGH,
            context=context,
            cause=cause,
            retryable=True,
            http_status=502,
            **kwargs,
        )


class AIRateLimitError(AIException):
    """Raised when an AI provider rate limit is exceeded."""

    def __init__(
        self,
        provider: str,
        retry_after: int | None = None,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._retry_after = retry_after
        msg = f"Rate limit exceeded for AI provider '{provider}'"
        if retry_after:
            msg += f" (retry after {retry_after}s)"
        super().__init__(
            msg,
            provider=provider,
            error_code=AIErrors.RATE_LIMITED.code,
            user_message=user_message or "Too many AI requests. Please try again later.",
            context=context,
            retryable=True,
            http_status=429,
            **kwargs,
        )

    @property
    def retry_after(self) -> int | None:
        return self._retry_after


class AIInvalidRequestError(AIException):
    """Raised when an AI request is invalid."""

    def __init__(
        self,
        provider: str,
        reason: str = "",
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        msg = f"Invalid request to AI provider '{provider}'"
        if reason:
            msg += f": {reason}"
        super().__init__(
            msg,
            provider=provider,
            error_code=AIErrors.INVALID_REQUEST.code,
            user_message="The AI request is invalid.",
            context=context,
            **kwargs,
        )


class AIProcessingError(AIException):
    """Raised when AI processing fails."""

    def __init__(
        self,
        provider: str,
        operation: str = "",
        reason: str = "",
        *,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._operation = operation
        msg = f"AI processing failed for provider '{provider}'"
        if operation:
            msg += f" during '{operation}'"
        if reason:
            msg += f": {reason}"
        super().__init__(
            msg,
            provider=provider,
            error_code=AIErrors.PROCESSING_FAILED.code,
            user_message=user_message or "The AI service encountered an error.",
            severity=Severity.HIGH,
            context=context,
            cause=cause,
            retryable=True,
            **kwargs,
        )

    @property
    def operation(self) -> str:
        return self._operation


class AIModelNotFoundError(AIException):
    """Raised when an AI model is not found."""

    def __init__(
        self,
        provider: str,
        model: str,
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            f"AI model '{model}' not found in provider '{provider}'",
            provider=provider,
            model=model,
            error_code=AIErrors.MODEL_NOT_FOUND.code,
            user_message="The requested AI model is not available.",
            context=context,
            **kwargs,
        )


class AIQuotaExceededError(AIException):
    """Raised when an AI provider quota is exceeded."""

    def __init__(
        self,
        provider: str,
        quota_type: str = "usage",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._quota_type = quota_type
        super().__init__(
            f"Quota exceeded for AI provider '{provider}' ({quota_type})",
            provider=provider,
            error_code=AIErrors.QUOTA_EXCEEDED.code,
            user_message=user_message or "AI usage quota exceeded. Please upgrade your plan.",
            severity=Severity.HIGH,
            context=context,
            retryable=False,
            http_status=429,
            **kwargs,
        )

    @property
    def quota_type(self) -> str:
        return self._quota_type
