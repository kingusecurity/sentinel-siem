"""DI container and bootstrap constants for Sentinel SIEM.

Defines constants, defaults, and limits for the dependency injection
container and application bootstrap framework. These are NOT
configurable — they represent hard limits and safe defaults.
"""

from __future__ import annotations

from enum import Enum
from typing import Final


# ── Service Lifetimes ─────────────────────────────────────

class Lifetime:
    """Service lifetime constants.

    Determines how long a service instance lives and how
    many instances are created.

    - SINGLETON: One instance for the container lifetime.
    - SCOPED: One instance per resolution scope (e.g., per request).
    - TRANSIENT: A new instance every time it is resolved.
    """

    SINGLETON: Final[str] = "singleton"
    SCOPED: Final[str] = "scoped"
    TRANSIENT: Final[str] = "transient"


# ── Registration Keys ─────────────────────────────────────

class RegistrationKind:
    """Registration kind constants.

    - SERVICE: Standard service registration.
    - FACTORY: Factory function registration.
    - INSTANCE: Pre-built instance registration.
    """

    SERVICE: Final[str] = "service"
    FACTORY: Final[str] = "factory"
    INSTANCE: Final[str] = "instance"


# ── Container States ──────────────────────────────────────

class ContainerState:
    """Container lifecycle states."""

    CREATED: Final[str] = "created"
    BUILDING: Final[str] = "building"
    VALIDATING: Final[str] = "validating"
    READY: Final[str] = "ready"
    DISPOSING: Final[str] = "disposing"
    DISPOSED: Final[str] = "disposed"
    FAULTED: Final[str] = "faulted"


# ── Application States ───────────────────────────────────

class ApplicationState:
    """Application lifecycle states."""

    CREATED: Final[str] = "created"
    CONFIGURING: Final[str] = "configuring"
    STARTING: Final[str] = "starting"
    RUNNING: Final[str] = "running"
    STOPPING: Final[str] = "stopping"
    STOPPED: Final[str] = "stopped"
    FAULTED: Final[str] = "faulted"


# ── Health States ─────────────────────────────────────────

class HealthStatus:
    """Health check status values."""

    HEALTHY: Final[str] = "healthy"
    DEGRADED: Final[str] = "degraded"
    UNHEALTHY: Final[str] = "unhealthy"
    UNKNOWN: Final[str] = "unknown"


# ── Lifecycle Events ─────────────────────────────────────

class LifecycleEvent:
    """Application lifecycle event names."""

    BEFORE_STARTUP: Final[str] = "before_startup"
    STARTUP: Final[str] = "startup"
    AFTER_STARTUP: Final[str] = "after_startup"
    BEFORE_SHUTDOWN: Final[str] = "before_shutdown"
    SHUTDOWN: Final[str] = "shutdown"
    AFTER_SHUTDOWN: Final[str] = "after_shutdown"


# ── Provider Categories ──────────────────────────────────

class ProviderCategory:
    """Categories for service providers."""

    CONFIGURATION: Final[str] = "configuration"
    LOGGING: Final[str] = "logging"
    DATABASE: Final[str] = "database"
    CACHE: Final[str] = "cache"
    QUEUE: Final[str] = "queue"
    STORAGE: Final[str] = "storage"
    AI: Final[str] = "ai"
    PLUGIN: Final[str] = "plugin"
    SCHEDULER: Final[str] = "scheduler"
    NOTIFICATION: Final[str] = "notification"
    SECURITY: Final[str] = "security"
    MONITORING: Final[str] = "monitoring"


# ── Defaults ──────────────────────────────────────────────

DEFAULT_SCOPE_NAME: Final[str] = "__default__"
ROOT_SCOPE_NAME: Final[str] = "__root__"
MAX_RESOLUTION_DEPTH: Final[int] = 50
MAX_REGISTRATIONS: Final[int] = 10_000
MAX_SINGLETONS: Final[int] = 1_000
DIAGNOSTICS_HISTORY_SIZE: Final[int] = 100
HEALTH_CHECK_TIMEOUT_SECONDS: Final[float] = 5.0
STARTUP_TIMEOUT_SECONDS: Final[float] = 300.0
SHUTDOWN_TIMEOUT_SECONDS: Final[float] = 30.0


# ── Sentinel Values ──────────────────────────────────────

_MISSING: Final[object] = object()
"""Sentinel for missing dependencies during resolution."""

_UNSET: Final[object] = object()
"""Sentinel for unset optional dependencies."""
