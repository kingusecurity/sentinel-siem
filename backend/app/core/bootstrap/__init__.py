"""DI container and application bootstrap for Sentinel SIEM.

This package provides the core infrastructure for dependency injection,
service registration, and application lifecycle management.

Core Components:
    - ServiceContainer: DI container with singleton/scoped/transient lifetimes
    - ServiceRegistry: Thread-safe service registration
    - LifecycleManager: Application lifecycle event management
    - PluginManager: Plugin discovery and management
    - HealthCheckManager: Service health monitoring
    - DiagnosticsManager: Container introspection
    - Bootstrap: Application startup orchestrator

Usage:
    from app.core.bootstrap import Bootstrap

    bootstrap = Bootstrap()
    bootstrap.configure(settings)
    await bootstrap.startup()
    # ... application running ...
    await bootstrap.shutdown()
"""

from app.core.bootstrap.constants import (
    ApplicationState,
    ContainerState,
    HealthStatus,
    LifecycleEvent,
    Lifetime,
    ProviderCategory,
)
from app.core.bootstrap.exceptions import (
    BootstrapError,
    ContainerError,
    HealthCheckError,
    LifecycleError,
    PluginDependencyError,
    PluginDiscoveryError,
    PluginError,
    PluginLoadError,
    RegistrationError,
    ResolutionError,
    ValidationError,
)
from app.core.bootstrap.interfaces import (
    IHealthCheck,
    ILifecycleManager,
    IPlugin,
    IPluginDiscovery,
    IServiceProvider,
    IServiceRegistry,
    IDiagnostics,
)
from app.core.bootstrap.container import ServiceContainer
from app.core.bootstrap.registry import ServiceRegistry
from app.core.bootstrap.lifecycle import LifecycleManager
from app.core.bootstrap.plugins import PluginManager
from app.core.bootstrap.health import HealthCheckManager
from app.core.bootstrap.diagnostics import DiagnosticsManager
from app.core.bootstrap.application import Application
from app.core.bootstrap.startup import StartupManager
from app.core.bootstrap.shutdown import ShutdownManager
from app.core.bootstrap.bootstrap import Bootstrap

__all__ = [
    # Constants
    "ApplicationState",
    "ContainerState",
    "HealthStatus",
    "LifecycleEvent",
    "Lifetime",
    "ProviderCategory",
    # Exceptions
    "BootstrapError",
    "ContainerError",
    "HealthCheckError",
    "LifecycleError",
    "PluginDependencyError",
    "PluginDiscoveryError",
    "PluginError",
    "PluginLoadError",
    "RegistrationError",
    "ResolutionError",
    "ValidationError",
    # Interfaces
    "IHealthCheck",
    "ILifecycleManager",
    "IPlugin",
    "IPluginDiscovery",
    "IServiceProvider",
    "IServiceRegistry",
    "IDiagnostics",
    # Core
    "ServiceContainer",
    "ServiceRegistry",
    "LifecycleManager",
    "PluginManager",
    "HealthCheckManager",
    "DiagnosticsManager",
    "Application",
    "StartupManager",
    "ShutdownManager",
    "Bootstrap",
]
