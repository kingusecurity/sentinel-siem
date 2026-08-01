"""Service provider abstractions for Sentinel SIEM.

Defines base provider classes and provider registry for
extensible service creation. Providers are responsible for
creating service instances for specific categories of services.

No implementations — only infrastructure for future providers.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from app.core.bootstrap.constants import ProviderCategory
from app.core.bootstrap.interfaces import IServiceProvider


class BaseProvider(IServiceProvider):
    """Base class for all service providers.

    Provides common functionality and defaults for providers.

    Subclasses must implement:
    - can_provide()
    - create()
    - health_check()
    """

    def __init__(
        self,
        name: str,
        category: str,
        priority: int = 100,
    ) -> None:
        self._name = name
        self._category = category
        self._priority = priority
        self._initialized = False

    @property
    def name(self) -> str:
        return self._name

    @property
    def category(self) -> str:
        return self._category

    @property
    def priority(self) -> int:
        return self._priority

    @property
    def is_initialized(self) -> bool:
        return self._initialized

    @abstractmethod
    def can_provide(self, service_type: type) -> bool:
        """Check if this provider can create instances of the type."""

    @abstractmethod
    def create(self, service_type: type, **kwargs: Any) -> Any:
        """Create an instance of the service."""

    async def initialize(self) -> None:
        """Initialize the provider. Override for custom initialization."""
        self._initialized = True

    async def shutdown(self) -> None:
        """Shutdown the provider. Override for custom cleanup."""
        self._initialized = False

    def health_check(self) -> dict[str, Any]:
        """Default health check — provider is healthy if initialized."""
        return {
            "status": "healthy" if self._initialized else "unknown",
            "provider": self._name,
            "category": self._category,
        }


# ── Provider Registry ─────────────────────────────────────

class ProviderRegistry:
    """Registry for service providers.

    Manages provider registration, lookup, and lifecycle.

    Example:
        registry = ProviderRegistry()
        registry.register(DatabaseProvider())
        provider = registry.get_provider(DatabaseService)
    """

    def __init__(self) -> None:
        self._providers: list[IServiceProvider] = []
        self._by_name: dict[str, IServiceProvider] = {}
        self._by_category: dict[str, list[IServiceProvider]] = {}

    def register(self, provider: IServiceProvider) -> None:
        """Register a provider.

        Args:
            provider: The provider to register.

        Raises:
            ValueError: If a provider with the same name exists.
        """
        if provider.name in self._by_name:
            raise ValueError(
                f"Provider '{provider.name}' is already registered"
            )

        self._providers.append(provider)
        self._by_name[provider.name] = provider

        category = provider.category
        if category not in self._by_category:
            self._by_category[category] = []
        self._by_category[category].append(provider)

        # Sort by priority
        self._providers.sort(key=lambda p: p.priority)
        for cat_providers in self._by_category.values():
            cat_providers.sort(key=lambda p: p.priority)

    def unregister(self, name: str) -> bool:
        """Unregister a provider by name.

        Returns:
            True if the provider was found and removed.
        """
        provider = self._by_name.pop(name, None)
        if provider is None:
            return False

        self._providers.remove(provider)

        category = provider.category
        if category in self._by_category:
            try:
                self._by_category[category].remove(provider)
            except ValueError:
                pass
            if not self._by_category[category]:
                del self._by_category[category]

        return True

    def get_provider(self, service_type: type) -> IServiceProvider | None:
        """Find the best provider for a service type.

        Returns the highest-priority provider that can handle the type.
        """
        for provider in self._providers:
            if provider.can_provide(service_type):
                return provider
        return None

    def get_by_name(self, name: str) -> IServiceProvider | None:
        """Get a provider by name."""
        return self._by_name.get(name)

    def get_by_category(self, category: str) -> list[IServiceProvider]:
        """Get all providers for a category."""
        return list(self._by_category.get(category, []))

    async def initialize_all(self) -> None:
        """Initialize all registered providers."""
        for provider in self._providers:
            if not provider.is_initialized:
                await provider.initialize()

    async def shutdown_all(self) -> None:
        """Shutdown all registered providers (reverse priority order)."""
        for provider in reversed(self._providers):
            if provider.is_initialized:
                await provider.shutdown()

    def health_check_all(self) -> dict[str, Any]:
        """Run health checks on all providers."""
        results: dict[str, Any] = {}
        for provider in self._providers:
            try:
                results[provider.name] = provider.health_check()
            except Exception as e:
                results[provider.name] = {
                    "status": "unhealthy",
                    "error": str(e),
                }
        return results

    @property
    def count(self) -> int:
        """Return the number of registered providers."""
        return len(self._providers)

    @property
    def categories(self) -> list[str]:
        """Return all registered provider categories."""
        return list(self._by_category.keys())


# ── Extension Point Providers (Design Only) ───────────────

class ConfigurationProvider(BaseProvider):
    """EXTENSION POINT — Configuration provider.

    Not implemented. When integrating:
    1. Load configuration from environment/files
    2. Register configuration values in the container
    3. Support hot-reload via file watching
    """

    def __init__(self) -> None:
        super().__init__(
            name="configuration",
            category=ProviderCategory.CONFIGURATION,
            priority=10,  # Very high priority — needed by everything
        )

    def can_provide(self, service_type: type) -> bool:
        return False  # No services registered yet

    def create(self, service_type: type, **kwargs: Any) -> Any:
        raise NotImplementedError("ConfigurationProvider not implemented")


class LoggingProvider(BaseProvider):
    """EXTENSION POINT — Logging provider.

    Not implemented. When integrating:
    1. Configure structlog/loguru
    2. Register logger factory
    3. Set up handlers and formatters
    """

    def __init__(self) -> None:
        super().__init__(
            name="logging",
            category=ProviderCategory.LOGGING,
            priority=20,
        )

    def can_provide(self, service_type: type) -> bool:
        return False

    def create(self, service_type: type, **kwargs: Any) -> Any:
        raise NotImplementedError("LoggingProvider not implemented")


class DatabaseProvider(BaseProvider):
    """EXTENSION POINT — Database provider.

    Not implemented. When integrating:
    1. Create SQLAlchemy engine
    2. Register session factory
    3. Set up connection pooling
    """

    def __init__(self) -> None:
        super().__init__(
            name="database",
            category=ProviderCategory.DATABASE,
            priority=30,
        )

    def can_provide(self, service_type: type) -> bool:
        return False

    def create(self, service_type: type, **kwargs: Any) -> Any:
        raise NotImplementedError("DatabaseProvider not implemented")


class CacheProvider(BaseProvider):
    """EXTENSION POINT — Cache/Redis provider.

    Not implemented. When integrating:
    1. Create Redis connection pool
    2. Register cache interfaces
    3. Set up serialization
    """

    def __init__(self) -> None:
        super().__init__(
            name="cache",
            category=ProviderCategory.CACHE,
            priority=35,
        )

    def can_provide(self, service_type: type) -> bool:
        return False

    def create(self, service_type: type, **kwargs: Any) -> Any:
        raise NotImplementedError("CacheProvider not implemented")


class QueueProvider(BaseProvider):
    """EXTENSION POINT — Queue/Celery provider.

    Not implemented. When integrating:
    1. Create Celery app
    2. Register task queue interfaces
    3. Set up worker configuration
    """

    def __init__(self) -> None:
        super().__init__(
            name="queue",
            category=ProviderCategory.QUEUE,
            priority=40,
        )

    def can_provide(self, service_type: type) -> bool:
        return False

    def create(self, service_type: type, **kwargs: Any) -> Any:
        raise NotImplementedError("QueueProvider not implemented")


class AIProvider(BaseProvider):
    """EXTENSION POINT — AI/ML provider.

    Not implemented. When integrating:
    1. Register AI model interfaces
    2. Set up provider-specific clients
    3. Configure rate limiting
    """

    def __init__(self) -> None:
        super().__init__(
            name="ai",
            category=ProviderCategory.AI,
            priority=50,
        )

    def can_provide(self, service_type: type) -> bool:
        return False

    def create(self, service_type: type, **kwargs: Any) -> Any:
        raise NotImplementedError("AIProvider not implemented")


class StorageProvider(BaseProvider):
    """EXTENSION POINT — Object storage provider (S3/MinIO).

    Not implemented. When integrating:
    1. Create S3/MinIO client
    2. Register storage interfaces
    3. Set up bucket configuration
    """

    def __init__(self) -> None:
        super().__init__(
            name="storage",
            category=ProviderCategory.STORAGE,
            priority=45,
        )

    def can_provide(self, service_type: type) -> bool:
        return False

    def create(self, service_type: type, **kwargs: Any) -> Any:
        raise NotImplementedError("StorageProvider not implemented")


class SchedulerProvider(BaseProvider):
    """EXTENSION POINT — Scheduler provider.

    Not implemented. When integrating:
    1. Create scheduler (APScheduler, Celery Beat)
    2. Register job interfaces
    3. Set up cron expressions
    """

    def __init__(self) -> None:
        super().__init__(
            name="scheduler",
            category=ProviderCategory.SCHEDULER,
            priority=55,
        )

    def can_provide(self, service_type: type) -> bool:
        return False

    def create(self, service_type: type, **kwargs: Any) -> Any:
        raise NotImplementedError("SchedulerProvider not implemented")
