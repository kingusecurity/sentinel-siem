"""Service lifetime scopes for Sentinel SIEM.

Implements scope management for the DI container. Scopes control
the lifetime of service instances and enable proper resource cleanup.

Scope hierarchy:
- Root scope: Container-level, holds singletons
- Named scopes: Request-level, task-level, etc.
- Transient: No scope, new instance every time

Thread-safe via asyncio locks. Async-compatible.
"""

from __future__ import annotations

import asyncio
import threading
import uuid
from dataclasses import dataclass, field
from typing import Any

from app.core.bootstrap.constants import Lifetime, ROOT_SCOPE_NAME


@dataclass
class ServiceEntry:
    """Tracks a service instance within a scope.

    Attributes:
        service_type: The registered service interface type.
        instance: The resolved instance.
        lifetime: The service lifetime.
        name: Optional named registration.
        disposed: Whether the instance has been disposed.
    """

    service_type: type
    instance: Any
    lifetime: str
    name: str | None = None
    disposed: bool = False


class Scope:
    """A resolution scope that manages service instance lifetimes.

    Each scope holds its own set of scoped and transient instances.
    Singleton instances are always resolved from the root scope.

    Scopes are disposable — calling dispose() releases all
    held resources.

    Example:
        scope = Scope("request-123")
        instance = scope.get_or_create(MyService, factory)
        # ... use instance ...
        scope.dispose()
    """

    def __init__(
        self,
        name: str | None = None,
        parent: Scope | None = None,
    ) -> None:
        """Initialize a scope.

        Args:
            name: Scope identifier (auto-generated if None).
            parent: Parent scope for hierarchical resolution.
        """
        self._name = name or str(uuid.uuid4())
        self._parent = parent
        self._instances: dict[str, ServiceEntry] = {}
        self._lock = threading.Lock()
        self._disposed = False

    @property
    def name(self) -> str:
        """Return the scope name."""
        return self._name

    @property
    def is_disposed(self) -> bool:
        """Return whether the scope has been disposed."""
        return self._disposed

    def _instance_key(self, service_type: type, name: str | None = None) -> str:
        """Generate a unique key for a service registration."""
        key = service_type.__qualname__
        if name:
            key = f"{key}::{name}"
        return key

    def get_or_create(
        self,
        service_type: type,
        factory: Any,
        *,
        name: str | None = None,
        lifetime: str = Lifetime.TRANSIENT,
    ) -> Any:
        """Get an existing instance or create a new one.

        For singletons, delegates to the root scope.
        For scoped services, creates one per scope.
        For transient services, always creates a new instance.

        Args:
            service_type: The service type being resolved.
            factory: Callable that creates the instance.
            name: Optional named registration.
            lifetime: The service lifetime.

        Returns:
            The service instance.

        Raises:
            RuntimeError: If the scope has been disposed.
        """
        if self._disposed:
            raise RuntimeError(f"Scope '{self._name}' has been disposed")

        # Singletons always come from root
        if lifetime == Lifetime.SINGLETON:
            root = self._get_root()
            return root._get_or_create_entry(
                service_type, factory, name, lifetime
            )

        # Transient always creates new
        if lifetime == Lifetime.TRANSIENT:
            return factory()

        # Scoped: one per scope
        return self._get_or_create_entry(service_type, factory, name, lifetime)

    async def get_or_create_async(
        self,
        service_type: type,
        factory: Any,
        *,
        name: str | None = None,
        lifetime: str = Lifetime.TRANSIENT,
    ) -> Any:
        """Async version of get_or_create.

        Supports both sync and async factory functions.
        """
        if self._disposed:
            raise RuntimeError(f"Scope '{self._name}' has been disposed")

        if lifetime == Lifetime.SINGLETON:
            root = self._get_root()
            return await root._get_or_create_entry_async(
                service_type, factory, name, lifetime
            )

        if lifetime == Lifetime.TRANSIENT:
            import inspect
            if inspect.iscoroutinefunction(factory):
                return await factory()
            return factory()

        return await self._get_or_create_entry_async(
            service_type, factory, name, lifetime
        )

    def _get_or_create_entry(
        self,
        service_type: type,
        factory: Any,
        name: str | None,
        lifetime: str,
    ) -> Any:
        """Get or create a service entry (thread-safe)."""
        key = self._instance_key(service_type, name)

        with self._lock:
            if key in self._instances:
                return self._instances[key].instance

        # Create outside lock to avoid holding during construction
        instance = factory()

        with self._lock:
            # Double-check after acquiring lock
            if key in self._instances:
                return self._instances[key].instance
            self._instances[key] = ServiceEntry(
                service_type=service_type,
                instance=instance,
                lifetime=lifetime,
                name=name,
            )
            return instance

    async def _get_or_create_entry_async(
        self,
        service_type: type,
        factory: Any,
        name: str | None,
        lifetime: str,
    ) -> Any:
        """Get or create a service entry (async version)."""
        key = self._instance_key(service_type, name)

        with self._lock:
            if key in self._instances:
                return self._instances[key].instance

        import inspect
        if inspect.iscoroutinefunction(factory):
            instance = await factory()
        else:
            instance = factory()

        with self._lock:
            if key in self._instances:
                return self._instances[key].instance
            self._instances[key] = ServiceEntry(
                service_type=service_type,
                instance=instance,
                lifetime=lifetime,
                name=name,
            )
            return instance

    def _get_root(self) -> Scope:
        """Walk up the scope chain to find the root scope."""
        current = self
        while current._parent is not None:
            current = current._parent
        return current

    def dispose(self) -> None:
        """Dispose of the scope and all held instances.

        Calls __del__ or close() on disposable instances.
        Does NOT dispose singletons (those are root-scoped).
        """
        if self._disposed:
            return

        self._disposed = True

        with self._lock:
            entries = list(self._instances.values())
            self._instances.clear()

        for entry in entries:
            if entry.disposed:
                continue
            entry.disposed = True
            self._dispose_instance(entry.instance)

    def _dispose_instance(self, instance: Any) -> None:
        """Dispose of a single service instance."""
        try:
            if hasattr(instance, "close") and callable(instance.close):
                import inspect
                if inspect.iscoroutinefunction(instance.close):
                    loop = asyncio.get_event_loop_policy().get_event_loop()
                    if loop.is_running():
                        asyncio.ensure_future(instance.close())
                    else:
                        loop.run_until_complete(instance.close())
                else:
                    instance.close()
            elif hasattr(instance, "__del__"):
                instance.__del__()
        except Exception:
            pass  # Disposal errors should not propagate

    def clear(self) -> None:
        """Clear all instances without disposing them."""
        with self._lock:
            self._instances.clear()

    @property
    def instance_count(self) -> int:
        """Return the number of instances in this scope."""
        with self._lock:
            return len(self._instances)

    def has_instance(self, service_type: type, name: str | None = None) -> bool:
        """Check if an instance of the type exists in this scope."""
        key = self._instance_key(service_type, name)
        with self._lock:
            return key in self._instances


class ScopeManager:
    """Manages the creation and disposal of scopes.

    Thread-safe scope management with automatic cleanup.

    Example:
        manager = ScopeManager()
        scope = manager.create_scope("request-123")
        # ... use scope ...
        manager.dispose_scope("request-123")
    """

    def __init__(self) -> None:
        self._scopes: dict[str, Scope] = {}
        self._lock = threading.Lock()
        self._root = Scope(ROOT_SCOPE_NAME)

    @property
    def root(self) -> Scope:
        """Return the root scope."""
        return self._root

    def create_scope(
        self,
        name: str | None = None,
        parent: Scope | None = None,
    ) -> Scope:
        """Create a new named scope.

        Args:
            name: Scope name (auto-generated if None).
            parent: Parent scope (defaults to root).

        Returns:
            The new Scope instance.

        Raises:
            ValueError: If a scope with the name already exists.
        """
        scope_name = name or str(uuid.uuid4())
        parent_scope = parent or self._root

        with self._lock:
            if scope_name in self._scopes:
                raise ValueError(f"Scope '{scope_name}' already exists")
            scope = Scope(scope_name, parent=parent_scope)
            self._scopes[scope_name] = scope
            return scope

    def get_scope(self, name: str) -> Scope | None:
        """Get a scope by name."""
        with self._lock:
            if name == ROOT_SCOPE_NAME:
                return self._root
            return self._scopes.get(name)

    def dispose_scope(self, name: str) -> bool:
        """Dispose and remove a scope.

        Returns:
            True if the scope was found and disposed.
        """
        with self._lock:
            scope = self._scopes.pop(name, None)

        if scope is not None:
            scope.dispose()
            return True
        return False

    def dispose_all(self) -> None:
        """Dispose all scopes (except root)."""
        with self._lock:
            scopes = list(self._scopes.values())
            self._scopes.clear()

        for scope in scopes:
            scope.dispose()

    @property
    def scope_count(self) -> int:
        """Return the number of active scopes."""
        with self._lock:
            return len(self._scopes)

    @property
    def scope_names(self) -> list[str]:
        """Return the names of all active scopes."""
        with self._lock:
            return list(self._scopes.keys())
