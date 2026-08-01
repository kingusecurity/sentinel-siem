"""DI container and bootstrap exceptions for Sentinel SIEM.

Defines the exception hierarchy for dependency injection
container errors, registration errors, and bootstrap failures.
"""

from __future__ import annotations

from typing import Any


class BootstrapError(Exception):
    """Base exception for all bootstrap/DI errors."""

    def __init__(
        self,
        message: str,
        *,
        service_type: type | None = None,
        service_name: str | None = None,
        cause: Exception | None = None,
    ) -> None:
        self._service_type = service_type
        self._service_name = service_name
        super().__init__(message)
        if cause is not None:
            self.__cause__ = cause

    @property
    def service_type(self) -> type | None:
        return self._service_type

    @property
    def service_name(self) -> str | None:
        return self._service_name


# ── Registration Errors ───────────────────────────────────

class RegistrationError(BootstrapError):
    """Raised when a service registration fails."""

    pass


class DuplicateRegistrationError(RegistrationError):
    """Raised when a service is registered twice."""

    def __init__(
        self,
        service_type: type,
        service_name: str | None = None,
    ) -> None:
        name = f"'{service_name}'" if service_name else str(service_type)
        super().__init__(
            f"Service {name} is already registered",
            service_type=service_type,
            service_name=service_name,
        )


class InvalidRegistrationError(RegistrationError):
    """Raised when a registration is invalid."""

    def __init__(
        self,
        message: str,
        service_type: type | None = None,
        reason: str = "",
    ) -> None:
        full_msg = f"Invalid registration for {service_type}: {message}"
        if reason:
            full_msg += f" ({reason})"
        super().__init__(
            full_msg,
            service_type=service_type,
        )


# ── Resolution Errors ─────────────────────────────────────

class ResolutionError(BootstrapError):
    """Raised when a service cannot be resolved."""

    pass


class ServiceNotFoundError(ResolutionError):
    """Raised when a requested service is not registered."""

    def __init__(
        self,
        service_type: type,
        service_name: str | None = None,
    ) -> None:
        name = f"'{service_name}'" if service_name else service_type.__name__
        super().__init__(
            f"Service {name} is not registered",
            service_type=service_type,
            service_name=service_name,
        )


class CircularDependencyError(ResolutionError):
    """Raised when a circular dependency is detected."""

    def __init__(
        self,
        dependency_chain: list[type],
    ) -> None:
        chain_str = " -> ".join(t.__name__ for t in dependency_chain)
        super().__init__(
            f"Circular dependency detected: {chain_str}",
            service_type=dependency_chain[0] if dependency_chain else None,
        )
        self._chain = list(dependency_chain)

    @property
    def chain(self) -> list[type]:
        return list(self._chain)


class ResolutionDepthExceededError(ResolutionError):
    """Raised when dependency resolution depth is exceeded."""

    def __init__(
        self,
        depth: int,
        service_type: type | None = None,
    ) -> None:
        super().__init__(
            f"Resolution depth exceeded ({depth} levels)",
            service_type=service_type,
        )


class ScopeError(ResolutionError):
    """Raised when a service is resolved from the wrong scope."""

    def __init__(
        self,
        message: str,
        service_type: type | None = None,
    ) -> None:
        super().__init__(
            message,
            service_type=service_type,
        )


# ── Container Errors ──────────────────────────────────────

class ContainerError(BootstrapError):
    """Raised when the container itself has an error."""

    pass


class ContainerDisposedError(ContainerError):
    """Raised when the container is used after disposal."""

    def __init__(self) -> None:
        super().__init__("Container has been disposed")


class ContainerNotReadyError(ContainerError):
    """Raised when the container is used before it is ready."""

    def __init__(self, state: str = "") -> None:
        super().__init__(
            f"Container is not ready (state: {state})"
        )


class CircularProviderError(ContainerError):
    """Raised when provider initialization has a cycle."""

    def __init__(self, provider_names: list[str]) -> None:
        chain = " -> ".join(provider_names)
        super().__init__(f"Circular provider dependency: {chain}")


# ── Validation Errors ─────────────────────────────────────

class ValidationError(BootstrapError):
    """Raised when container validation fails."""

    def __init__(
        self,
        issues: list[str] | None = None,
    ) -> None:
        self._issues = issues or []
        count = len(self._issues)
        super().__init__(
            f"Validation failed with {count} issue(s)"
        )

    @property
    def issues(self) -> list[str]:
        return list(self._issues)


class MissingInterfaceError(ValidationError):
    """Raised when a required interface has no implementation."""

    def __init__(self, interface_type: type) -> None:
        super().__init__(
            [f"No implementation registered for {interface_type.__name__}"]
        )
        self._interface_type = interface_type

    @property
    def interface_type(self) -> type:
        return self._interface_type


# ── Lifecycle Errors ──────────────────────────────────────

class LifecycleError(BootstrapError):
    """Raised when a lifecycle event fails."""

    def __init__(
        self,
        event: str,
        reason: str = "",
        cause: Exception | None = None,
    ) -> None:
        self._event = event
        message = f"Lifecycle event '{event}' failed"
        if reason:
            message += f": {reason}"
        super().__init__(message, cause=cause)

    @property
    def event(self) -> str:
        return self._event


class StartupError(LifecycleError):
    """Raised when application startup fails."""

    def __init__(
        self,
        reason: str = "",
        cause: Exception | None = None,
    ) -> None:
        super().__init__("startup", reason, cause)


class ShutdownError(LifecycleError):
    """Raised when application shutdown fails."""

    def __init__(
        self,
        reason: str = "",
        cause: Exception | None = None,
    ) -> None:
        super().__init__("shutdown", reason, cause)


# ── Plugin Errors ─────────────────────────────────────────

class PluginError(BootstrapError):
    """Raised when a plugin error occurs."""

    pass


class PluginDiscoveryError(PluginError):
    """Raised when plugin discovery fails."""

    def __init__(
        self,
        plugin_name: str,
        reason: str = "",
    ) -> None:
        message = f"Plugin discovery failed for '{plugin_name}'"
        if reason:
            message += f": {reason}"
        super().__init__(message)


class PluginLoadError(PluginError):
    """Raised when a plugin fails to load."""

    def __init__(
        self,
        plugin_name: str,
        reason: str = "",
        cause: Exception | None = None,
    ) -> None:
        message = f"Plugin '{plugin_name}' failed to load"
        if reason:
            message += f": {reason}"
        super().__init__(message, cause=cause)


class PluginDependencyError(PluginError):
    """Raised when a plugin dependency is missing."""

    def __init__(
        self,
        plugin_name: str,
        missing_dep: str,
    ) -> None:
        super().__init__(
            f"Plugin '{plugin_name}' missing dependency: {missing_dep}"
        )


# ── Health Errors ─────────────────────────────────────────

class HealthCheckError(BootstrapError):
    """Raised when a health check fails."""

    def __init__(
        self,
        check_name: str,
        reason: str = "",
        cause: Exception | None = None,
    ) -> None:
        self._check_name = check_name
        message = f"Health check '{check_name}' failed"
        if reason:
            message += f": {reason}"
        super().__init__(message, cause=cause)

    @property
    def check_name(self) -> str:
        return self._check_name
