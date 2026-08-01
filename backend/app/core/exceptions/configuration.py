"""Configuration exceptions for Sentinel SIEM.

Exceptions representing configuration errors. These are raised
by the configuration system and represent invalid or missing
configuration values.
"""

from __future__ import annotations

from typing import Any

from app.core.exceptions.base import ErrorContext, SentinelException
from app.core.exceptions.codes import ConfigErrors
from app.core.exceptions.constants import Category, Severity


class ConfigurationException(SentinelException):
    """Base class for all configuration exceptions."""

    def __init__(
        self,
        message: str,
        *,
        config_key: str | None = None,
        error_code: str | None = None,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._config_key = config_key
        super().__init__(
            message,
            error_code=error_code,
            user_message=user_message,
            severity=Severity.HIGH,
            category=Category.CONFIGURATION,
            context=context,
            cause=cause,
            **kwargs,
        )

    @property
    def config_key(self) -> str | None:
        return self._config_key


class ConfigurationFileNotFoundError(ConfigurationException):
    """Raised when a configuration file is not found."""

    def __init__(
        self,
        file_path: str,
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._file_path = file_path
        super().__init__(
            f"Configuration file not found: {file_path}",
            error_code=ConfigErrors.FILE_NOT_FOUND.code,
            user_message="The configuration file was not found.",
            context=context,
            retryable=False,
            **kwargs,
        )

    @property
    def file_path(self) -> str:
        return self._file_path


class ConfigurationValueError(ConfigurationException):
    """Raised when a configuration value is invalid."""

    def __init__(
        self,
        config_key: str,
        reason: str = "",
        *,
        rejected_value: Any = None,
        expected_type: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._rejected_value = rejected_value
        self._expected_type = expected_type
        message = f"Invalid configuration value for '{config_key}'"
        if reason:
            message += f": {reason}"
        super().__init__(
            message,
            config_key=config_key,
            error_code=ConfigErrors.INVALID_VALUE.code,
            user_message=f"The configuration value for '{config_key}' is invalid.",
            context=context,
            **kwargs,
        )

    @property
    def rejected_value(self) -> Any:
        return self._rejected_value

    @property
    def expected_type(self) -> str | None:
        return self._expected_type

    def to_dict(self) -> dict[str, Any]:
        result = super().to_dict()
        result["error"]["config"] = {
            "key": self._config_key,
            "expected_type": self._expected_type,
        }
        return result


class ConfigurationMissingError(ConfigurationException):
    """Raised when a required configuration value is missing."""

    def __init__(
        self,
        config_key: str,
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            f"Missing required configuration: {config_key}",
            config_key=config_key,
            error_code=ConfigErrors.MISSING_REQUIRED.code,
            user_message=f"Required configuration '{config_key}' is not set.",
            context=context,
            **kwargs,
        )


class ConfigurationParseError(ConfigurationException):
    """Raised when a configuration file cannot be parsed."""

    def __init__(
        self,
        file_path: str,
        reason: str = "",
        *,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._file_path = file_path
        message = f"Failed to parse configuration file: {file_path}"
        if reason:
            message += f": {reason}"
        super().__init__(
            message,
            error_code=ConfigErrors.PARSE_ERROR.code,
            user_message="The configuration file is invalid.",
            context=context,
            cause=cause,
            **kwargs,
        )

    @property
    def file_path(self) -> str:
        return self._file_path


class EnvironmentConfigurationError(ConfigurationException):
    """Raised when configuration is invalid for the environment."""

    def __init__(
        self,
        environment: str,
        issues: list[str] | None = None,
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._environment = environment
        self._issues = issues or []
        issues_str = "; ".join(self._issues) if self._issues else "unknown issues"
        super().__init__(
            f"Configuration invalid for environment '{environment}': {issues_str}",
            error_code=ConfigErrors.ENVIRONMENT_ERROR.code,
            user_message=f"Configuration is invalid for the '{environment}' environment.",
            context=context,
            **kwargs,
        )

    @property
    def environment(self) -> str:
        return self._environment

    @property
    def issues(self) -> list[str]:
        return list(self._issues)
