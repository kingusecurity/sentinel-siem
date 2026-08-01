"""Abstract interfaces for the DI container and bootstrap framework.

Defines the contracts that all DI components must implement.
These interfaces follow the Dependency Inversion Principle —
high-level modules depend on abstractions, not concretions.

All interfaces are framework-independent and support both
sync and async operations.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, TypeVar, overload

from app.core.bootstrap.constants import Lifetime

T = TypeVar("T")


# ── Service Registration ──────────────────────────────────

class IServiceRegistration(ABC):
    """Interface for a single service registration.

    Encapsulates all metadata about how a service is registered:
    its interface, implementation, lifetime, factory, and tags.
    """

    @property
    @abstractmethod
    def service_type(self) -> type:
        """The interface/abstraction type being registered."""

    @property
    @abstractmethod
    def implementation_type(self) -> type | None:
        """The concrete implementation type (None for factories/instances)."""

    @property
    @abstractmethod
    def lifetime(self) -> str:
        """The service lifetime (singleton, scoped, transient)."""

    @property
    @abstractmethod
    def name(self) -> str | None:
        """Optional named registration."""

    @property
    @abstractmethod
    def tags(self) -> frozenset[str]:
        """Tags for filtering registrations."""

    @property
    @abstractmethod
    def factory(self) -> Any:
        """Factory function or callable (None for type-based)."""

    @property
    @abstractmethod
    def instance(self) -> Any:
        """Pre-built instance (None for type/factory)."""

    @property
    @abstractmethod
    def kind(self) -> str:
        """Registration kind (service, factory, instance)."""


# ── Service Registry ──────────────────────────────────────

class IServiceRegistry(ABC):
    """Interface for the service registration registry.

    Stores and retrieves service registrations. Thread-safe.
    """

    @abstractmethod
    def register(
        self,
        service_type: type[T],
        implementation_type: type[T] | None = None,
        *,
        lifetime: str = Lifetime.SINGLETON,
        name: str | None = None,
        tags: set[str] | None = None,
    ) -> None:
        """Register a service type."""

    @abstractmethod
    def register_factory(
        self,
        service_type: type[T],
        factory: Any,
        *,
        lifetime: str = Lifetime.SINGLETON,
        name: str | None = None,
        tags: set[str] | None = None,
    ) -> None:
        """Register a factory function."""

    @abstractmethod
    def register_instance(
        self,
        service_type: type[T],
        instance: T,
        *,
        name: str | None = None,
        tags: set[str] | None = None,
    ) -> None:
        """Register a pre-built instance."""

    @abstractmethod
    def get_registration(
        self,
        service_type: type,
        name: str | None = None,
    ) -> IServiceRegistration | None:
        """Look up a registration by type and optional name."""

    @abstractmethod
    def get_all_registrations(
        self,
        service_type: type | None = None,
    ) -> list[IServiceRegistration]:
        """Get all registrations, optionally filtered by type."""

    @abstractmethod
    def has_registration(
        self,
        service_type: type,
        name: str | None = None,
    ) -> bool:
        """Check if a service is registered."""

    @abstractmethod
    def remove_registration(
        self,
        service_type: type,
        name: str | None = None,
    ) -> bool:
        """Remove a registration. Returns True if removed."""

    @abstractmethod
    def clear(self) -> None:
        """Remove all registrations."""


# ── DI Container ──────────────────────────────────────────

class IServiceContainer(ABC):
    """Interface for the dependency injection container.

    The container resolves services, manages scopes, and
    handles service lifecycle.
    """

    @abstractmethod
    def resolve(
        self,
        service_type: type[T],
        name: str | None = None,
        scope: str | None = None,
    ) -> T:
        """Resolve a service by type.

        Args:
            service_type: The interface/abstraction type.
            name: Optional named registration.
            scope: Optional scope name.

        Returns:
            An instance of the service.

        Raises:
            ServiceNotFoundError: If not registered.
        """

    @abstractmethod
    async def resolve_async(
        self,
        service_type: type[T],
        name: str | None = None,
        scope: str | None = None,
    ) -> T:
        """Resolve a service by type (async version)."""

    @abstractmethod
    def try_resolve(
        self,
        service_type: type[T],
        name: str | None = None,
        scope: str | None = None,
    ) -> T | None:
        """Try to resolve a service. Returns None if not registered."""

    @abstractmethod
    def resolve_all(
        self,
        service_type: type,
        scope: str | None = None,
    ) -> list[Any]:
        """Resolve all registrations of a type."""

    @abstractmethod
    def create_scope(self, name: str | None = None) -> str:
        """Create a new resolution scope.

        Returns:
            The scope name/identifier.
        """

    @abstractmethod
    def dispose_scope(self, name: str) -> None:
        """Dispose of a scope and its transient instances."""

    @abstractmethod
    def build(self) -> None:
        """Build the container (validate, seal registrations)."""

    @abstractmethod
    def dispose(self) -> None:
        """Dispose of the container and all singleton instances."""


# ── Service Provider ──────────────────────────────────────

class IServiceProvider(ABC):
    """Interface for service providers.

    Providers are responsible for creating service instances.
    Each provider handles a specific category of services.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """The provider name."""

    @property
    @abstractmethod
    def category(self) -> str:
        """The provider category."""

    @property
    @abstractmethod
    def priority(self) -> int:
        """Provider priority (lower = higher priority)."""

    @abstractmethod
    def can_provide(self, service_type: type) -> bool:
        """Check if this provider can create instances of the type."""

    @abstractmethod
    def create(self, service_type: type, **kwargs: Any) -> Any:
        """Create an instance of the service."""

    @abstractmethod
    async def initialize(self) -> None:
        """Initialize the provider."""

    @abstractmethod
    async def shutdown(self) -> None:
        """Shutdown the provider."""

    @abstractmethod
    def health_check(self) -> dict[str, Any]:
        """Run a health check on the provider."""


# ── Lifecycle Manager ─────────────────────────────────────

class ILifecycleManager(ABC):
    """Interface for application lifecycle management."""

    @abstractmethod
    def on(
        self,
        event: str,
        callback: Any,
        priority: int = 0,
    ) -> None:
        """Register a callback for a lifecycle event."""

    @abstractmethod
    def off(self, event: str, callback: Any) -> None:
        """Unregister a callback for a lifecycle event."""

    @abstractmethod
    async def emit(self, event: str, **kwargs: Any) -> None:
        """Emit a lifecycle event to all registered callbacks."""

    @abstractmethod
    async def startup(self) -> None:
        """Run the startup sequence."""

    @abstractmethod
    async def shutdown(self) -> None:
        """Run the shutdown sequence."""


# ── Health Check ──────────────────────────────────────────

class IHealthCheck(ABC):
    """Interface for health checks."""

    @property
    @abstractmethod
    def name(self) -> str:
        """The health check name."""

    @abstractmethod
    async def check(self) -> dict[str, Any]:
        """Run the health check.

        Returns:
            Dictionary with status, message, and diagnostics.
        """


# ── Plugin ────────────────────────────────────────────────

class IPlugin(ABC):
    """Interface for plugins."""

    @property
    @abstractmethod
    def name(self) -> str:
        """The plugin name."""

    @property
    @abstractmethod
    def version(self) -> str:
        """The plugin version."""

    @property
    @abstractmethod
    def dependencies(self) -> list[str]:
        """Plugin dependencies (other plugin names)."""

    @abstractmethod
    async def initialize(self, container: Any) -> None:
        """Initialize the plugin with the DI container."""

    @abstractmethod
    async def shutdown(self) -> None:
        """Shutdown the plugin."""

    @abstractmethod
    def health_check(self) -> dict[str, Any]:
        """Run a health check on the plugin."""


# ── Plugin Discovery ──────────────────────────────────────

class IPluginDiscovery(ABC):
    """Interface for plugin discovery."""

    @abstractmethod
    def discover(self) -> list[type[IPlugin]]:
        """Discover available plugins."""

    @abstractmethod
    def load(self, plugin_type: type[IPlugin]) -> IPlugin:
        """Load a plugin instance."""

    @abstractmethod
    async def initialize_all(self, container: Any) -> None:
        """Initialize all discovered plugins."""


# ── Diagnostics ───────────────────────────────────────────

class IDiagnostics(ABC):
    """Interface for container diagnostics."""

    @abstractmethod
    def get_registered_services(self) -> dict[str, Any]:
        """Get all registered services and their metadata."""

    @abstractmethod
    def get_dependency_graph(self) -> dict[str, list[str]]:
        """Get the dependency graph."""

    @abstractmethod
    def get_resolution_history(self) -> list[dict[str, Any]]:
        """Get recent resolution history."""

    @abstractmethod
    def validate(self) -> list[str]:
        """Validate the container and return issues."""
