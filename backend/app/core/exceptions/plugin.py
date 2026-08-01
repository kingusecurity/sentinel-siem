"""Plugin exceptions for Sentinel SIEM.

Exceptions representing plugin system errors. These are raised
during plugin loading, initialization, and execution.
"""

from __future__ import annotations

from typing import Any

from app.core.exceptions.base import ErrorContext, SentinelException
from app.core.exceptions.codes import PluginErrors
from app.core.exceptions.constants import Category, Severity


class PluginException(SentinelException):
    """Base class for all plugin exceptions."""

    def __init__(
        self,
        message: str,
        *,
        plugin_id: str | None = None,
        error_code: str | None = None,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._plugin_id = plugin_id
        super().__init__(
            message,
            error_code=error_code,
            user_message=user_message,
            severity=Severity.MEDIUM,
            category=Category.PLUGIN,
            context=context,
            cause=cause,
            **kwargs,
        )

    @property
    def plugin_id(self) -> str | None:
        return self._plugin_id


class PluginNotFoundError(PluginException):
    """Raised when a plugin is not found."""

    def __init__(
        self,
        plugin_id: str,
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            f"Plugin '{plugin_id}' not found",
            plugin_id=plugin_id,
            error_code=PluginErrors.NOT_FOUND.code,
            user_message="The requested plugin was not found.",
            context=context,
            http_status=404,
            **kwargs,
        )


class PluginLoadError(PluginException):
    """Raised when a plugin fails to load."""

    def __init__(
        self,
        plugin_id: str,
        reason: str = "",
        *,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        message = f"Failed to load plugin '{plugin_id}'"
        if reason:
            message += f": {reason}"
        super().__init__(
            message,
            plugin_id=plugin_id,
            error_code=PluginErrors.LOAD_FAILED.code,
            user_message="Failed to load the plugin.",
            context=context,
            cause=cause,
            **kwargs,
        )


class PluginInitializationError(PluginException):
    """Raised when a plugin fails to initialize."""

    def __init__(
        self,
        plugin_id: str,
        reason: str = "",
        *,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        message = f"Plugin '{plugin_id}' initialization failed"
        if reason:
            message += f": {reason}"
        super().__init__(
            message,
            plugin_id=plugin_id,
            error_code=PluginErrors.INITIALIZATION_FAILED.code,
            user_message="Failed to initialize the plugin.",
            context=context,
            cause=cause,
            **kwargs,
        )


class PluginDependencyError(PluginException):
    """Raised when a plugin dependency is missing."""

    def __init__(
        self,
        plugin_id: str,
        dependency: str,
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._dependency = dependency
        super().__init__(
            f"Plugin '{plugin_id}' missing dependency: {dependency}",
            plugin_id=plugin_id,
            error_code=PluginErrors.DEPENDENCY_MISSING.code,
            user_message="A required dependency is missing.",
            context=context,
            **kwargs,
        )

    @property
    def dependency(self) -> str:
        return self._dependency


class PluginVersionError(PluginException):
    """Raised when a plugin version is incompatible."""

    def __init__(
        self,
        plugin_id: str,
        required_version: str,
        actual_version: str,
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._required_version = required_version
        self._actual_version = actual_version
        super().__init__(
            f"Plugin '{plugin_id}' version {actual_version} incompatible (requires {required_version})",
            plugin_id=plugin_id,
            error_code=PluginErrors.VERSION_INCOMPATIBLE.code,
            user_message="The plugin version is incompatible.",
            context=context,
            **kwargs,
        )

    @property
    def required_version(self) -> str:
        return self._required_version

    @property
    def actual_version(self) -> str:
        return self._actual_version


class PluginExecutionError(PluginException):
    """Raised when a plugin fails during execution."""

    def __init__(
        self,
        plugin_id: str,
        operation: str = "",
        reason: str = "",
        *,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._operation = operation
        message = f"Plugin '{plugin_id}' execution failed"
        if operation:
            message += f" during '{operation}'"
        if reason:
            message += f": {reason}"
        super().__init__(
            message,
            plugin_id=plugin_id,
            error_code=PluginErrors.EXECUTION_FAILED.code,
            user_message="The plugin encountered an error.",
            severity=Severity.HIGH,
            context=context,
            cause=cause,
            retryable=True,
            **kwargs,
        )

    @property
    def operation(self) -> str:
        return self._operation
