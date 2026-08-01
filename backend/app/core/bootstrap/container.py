"""Dependency injection container for Sentinel SIEM.

Enterprise DI container supporting singleton, scoped, and transient
lifetimes. Thread-safe. Async-compatible. Diagnostic-aware.

Design decisions:
- Container is the composition root — all dependencies are wired here
- Thread-safe via threading.Lock for sync, asyncio for async
- Circular dependency detection via resolution chain tracking
- Diagnostic mode tracks all resolutions for debugging
- Container is disposable — singletons are released on dispose
"""

from __future__ import annotations

import inspect
import threading
from collections import defaultdict
from typing import Any, TypeVar

from app.core.bootstrap.constants import (
    ContainerState,
    Lifetime,
    MAX_RESOLUTION_DEPTH,
    _MISSING,
)
from app.core.bootstrap.exceptions import (
    CircularDependencyError,
    ContainerDisposedError,
    ContainerNotReadyError,
    ResolutionDepthExceededError,
    ResolutionError,
    ServiceNotFoundError,
)
from app.core.bootstrap.interfaces import IServiceContainer
from app.core.bootstrap.registry import ServiceRegistry
from app.core.bootstrap.scopes import Scope, ScopeManager

T = TypeVar("T")


class ServiceContainer(IServiceContainer):
    """Enterprise dependency injection container.

    Resolves services by type, manages scopes, and handles
    service lifecycle. Thread-safe.

    Example:
        container = ServiceContainer()
        container.register(MyInterface, MyImplementation)
        container.build()

        instance = container.resolve(MyInterface)
        container.dispose()
    """

    def __init__(self, name: str = "default") -> None:
        self._name = name
        self._state = ContainerState.CREATED
        self._registry = ServiceRegistry()
        self._scope_manager = ScopeManager()
        self._singletons: dict[str, Any] = {}
        self._singleton_lock = threading.Lock()
        self._resolution_chain: list[type] = []
        self._resolution_lock = threading.Lock()
        self._diagnostics_enabled = False
        self._resolution_history: list[dict[str, Any]] = []
        self._max_history = 100

    @property
    def name(self) -> str:
        return self._name

    @property
    def state(self) -> str:
        return self._state

    @property
    def is_ready(self) -> bool:
        return self._state == ContainerState.READY

    # ── Registration Delegation ───────────────────────────

    def register(
        self,
        service_type: type[T],
        implementation_type: type[T] | None = None,
        *,
        lifetime: str = Lifetime.SINGLETON,
        name: str | None = None,
        tags: set[str] | None = None,
    ) -> ServiceContainer:
        """Register a service. Returns self for chaining."""
        self._registry.register(
            service_type, implementation_type,
            lifetime=lifetime, name=name, tags=tags,
        )
        return self

    def register_factory(
        self,
        service_type: type[T],
        factory: Any,
        *,
        lifetime: str = Lifetime.SINGLETON,
        name: str | None = None,
        tags: set[str] | None = None,
    ) -> ServiceContainer:
        """Register a factory. Returns self for chaining."""
        self._registry.register_factory(
            service_type, factory,
            lifetime=lifetime, name=name, tags=tags,
        )
        return self

    def register_instance(
        self,
        service_type: type[T],
        instance: T,
        *,
        name: str | None = None,
        tags: set[str] | None = None,
    ) -> ServiceContainer:
        """Register a pre-built instance. Returns self for chaining."""
        self._registry.register_instance(
            service_type, instance,
            name=name, tags=tags,
        )
        return self

    # ── Resolution ────────────────────────────────────────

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
            CircularDependencyError: If circular deps detected.
            ContainerDisposedError: If container is disposed.
        """
        if self._state == ContainerState.DISPOSED:
            raise ContainerDisposedError()

        instance = self._resolve_impl(service_type, name, scope)
        return instance

    async def resolve_async(
        self,
        service_type: type[T],
        name: str | None = None,
        scope: str | None = None,
    ) -> T:
        """Resolve a service by type (async version)."""
        if self._state == ContainerState.DISPOSED:
            raise ContainerDisposedError()

        return await self._resolve_impl_async(service_type, name, scope)

    def try_resolve(
        self,
        service_type: type[T],
        name: str | None = None,
        scope: str | None = None,
    ) -> T | None:
        """Try to resolve a service. Returns None if not registered."""
        try:
            return self.resolve(service_type, name, scope)
        except ServiceNotFoundError:
            return None

    def resolve_all(
        self,
        service_type: type,
        scope: str | None = None,
    ) -> list[Any]:
        """Resolve all registrations of a type."""
        registrations = self._registry.get_all_registrations(service_type)
        return [
            self._resolve_registration(reg, scope)
            for reg in registrations
        ]

    # ── Scope Management ──────────────────────────────────

    def create_scope(self, name: str | None = None) -> str:
        """Create a new resolution scope."""
        return self._scope_manager.create_scope(name).name

    def dispose_scope(self, name: str) -> None:
        """Dispose of a scope and its transient instances."""
        self._scope_manager.dispose_scope(name)

    # ── Build & Dispose ───────────────────────────────────

    def build(self) -> None:
        """Build the container.

        Validates registrations and seals the registry.
        """
        if self._state in (ContainerState.READY, ContainerState.BUILDING):
            return

        self._state = ContainerState.BUILDING
        self._registry.seal()
        self._state = ContainerState.READY

    def dispose(self) -> None:
        """Dispose of the container and all singleton instances."""
        if self._state == ContainerState.DISPOSED:
            return

        self._state = ContainerState.DISPOSING

        # Dispose scopes
        self._scope_manager.dispose_all()

        # Dispose singletons
        with self._singleton_lock:
            singletons = list(self._singletons.values())
            self._singletons.clear()

        for instance in singletons:
            self._dispose_instance(instance)

        self._state = ContainerState.DISPOSED

    # ── Diagnostics ───────────────────────────────────────

    def enable_diagnostics(self) -> None:
        """Enable diagnostic tracking."""
        self._diagnostics_enabled = True

    def disable_diagnostics(self) -> None:
        """Disable diagnostic tracking."""
        self._diagnostics_enabled = False

    def get_resolution_history(self) -> list[dict[str, Any]]:
        """Get recent resolution history."""
        with self._resolution_lock:
            return list(self._resolution_history)

    # ── Internal Resolution ───────────────────────────────

    def _resolve_impl(
        self,
        service_type: type,
        name: str | None,
        scope_name: str | None,
    ) -> Any:
        """Internal resolution implementation."""
        # Check resolution depth
        with self._resolution_lock:
            depth = len(self._resolution_chain)
            if depth >= MAX_RESOLUTION_DEPTH:
                raise ResolutionDepthExceededError(depth, service_type)

            # Circular dependency detection
            if service_type in self._resolution_chain:
                chain = self._resolution_chain + [service_type]
                raise CircularDependencyError(chain)

            self._resolution_chain.append(service_type)

        try:
            registration = self._registry.get_registration(service_type, name)
            if registration is None:
                raise ServiceNotFoundError(service_type, name)

            # Instance registration
            if registration.instance is not None:
                return registration.instance

            # Get or create scope
            scope = self._get_scope(scope_name)

            # Resolve via factory or type
            if registration.factory is not None:
                factory = registration.factory
                instance = scope.get_or_create(
                    service_type, factory,
                    name=name, lifetime=registration.lifetime,
                )
            else:
                impl_type = registration.implementation_type or service_type
                factory = lambda t=impl_type: self._create_instance(t)
                instance = scope.get_or_create(
                    service_type, factory,
                    name=name, lifetime=registration.lifetime,
                )

            # Track diagnostics
            if self._diagnostics_enabled:
                self._track_resolution(service_type, name, True)

            return instance

        except (CircularDependencyError, ResolutionDepthExceededError):
            raise
        except ServiceNotFoundError:
            raise
        except Exception as e:
            if self._diagnostics_enabled:
                self._track_resolution(service_type, name, False, str(e))
            raise ResolutionError(
                f"Failed to resolve {service_type.__name__}: {e}",
                service_type=service_type,
            ) from e
        finally:
            with self._resolution_lock:
                if self._resolution_chain:
                    self._resolution_chain.pop()

    async def _resolve_impl_async(
        self,
        service_type: type,
        name: str | None,
        scope_name: str | None,
    ) -> Any:
        """Async resolution implementation."""
        with self._resolution_lock:
            depth = len(self._resolution_chain)
            if depth >= MAX_RESOLUTION_DEPTH:
                raise ResolutionDepthExceededError(depth, service_type)
            if service_type in self._resolution_chain:
                chain = self._resolution_chain + [service_type]
                raise CircularDependencyError(chain)
            self._resolution_chain.append(service_type)

        try:
            registration = self._registry.get_registration(service_type, name)
            if registration is None:
                raise ServiceNotFoundError(service_type, name)

            if registration.instance is not None:
                return registration.instance

            scope = self._get_scope(scope_name)

            if registration.factory is not None:
                factory = registration.factory
                instance = await scope.get_or_create_async(
                    service_type, factory,
                    name=name, lifetime=registration.lifetime,
                )
            else:
                impl_type = registration.implementation_type or service_type
                factory = lambda t=impl_type: self._create_instance(t)
                instance = await scope.get_or_create_async(
                    service_type, factory,
                    name=name, lifetime=registration.lifetime,
                )

            if self._diagnostics_enabled:
                self._track_resolution(service_type, name, True)

            return instance

        except (CircularDependencyError, ResolutionDepthExceededError):
            raise
        except ServiceNotFoundError:
            raise
        except Exception as e:
            if self._diagnostics_enabled:
                self._track_resolution(service_type, name, False, str(e))
            raise ResolutionError(
                f"Failed to resolve {service_type.__name__}: {e}",
                service_type=service_type,
            ) from e
        finally:
            with self._resolution_lock:
                if self._resolution_chain:
                    self._resolution_chain.pop()

    def _resolve_registration(
        self,
        registration: Any,
        scope_name: str | None,
    ) -> Any:
        """Resolve a specific registration."""
        if registration.instance is not None:
            return registration.instance

        scope = self._get_scope(scope_name)

        if registration.factory is not None:
            return scope.get_or_create(
                registration.service_type,
                registration.factory,
                name=registration.name,
                lifetime=registration.lifetime,
            )

        impl_type = registration.implementation_type or registration.service_type
        factory = lambda t=impl_type: self._create_instance(t)
        return scope.get_or_create(
            registration.service_type,
            factory,
            name=registration.name,
            lifetime=registration.lifetime,
        )

    def _create_instance(self, impl_type: type) -> Any:
        """Create an instance of a type by inspecting its __init__."""
        try:
            sig = inspect.signature(impl_type.__init__)
            kwargs: dict[str, Any] = {}
            for param_name, param in sig.parameters.items():
                if param_name == "self":
                    continue
                if param.annotation is inspect.Parameter.empty:
                    continue
                # Try to resolve the parameter type
                resolved = self.try_resolve(param.annotation)
                if resolved is not None:
                    kwargs[param_name] = resolved
                elif param.default is not inspect.Parameter.empty:
                    kwargs[param_name] = param.default
            return impl_type(**kwargs)
        except Exception:
            # Fallback: try with no arguments
            return impl_type()

    def _get_scope(self, scope_name: str | None) -> Scope:
        """Get or create a scope."""
        if scope_name is None:
            return self._scope_manager.root
        scope = self._scope_manager.get_scope(scope_name)
        if scope is None:
            scope = self._scope_manager.create_scope(scope_name)
        return scope

    def _dispose_instance(self, instance: Any) -> None:
        """Dispose of a service instance."""
        try:
            if hasattr(instance, "close") and callable(instance.close):
                if inspect.iscoroutinefunction(instance.close):
                    import asyncio
                    try:
                        loop = asyncio.get_event_loop_policy().get_event_loop()
                        if loop.is_running():
                            asyncio.ensure_future(instance.close())
                        else:
                            loop.run_until_complete(instance.close())
                    except RuntimeError:
                        pass
                else:
                    instance.close()
        except Exception:
            pass

    def _track_resolution(
        self,
        service_type: type,
        name: str | None,
        success: bool,
        error: str | None = None,
    ) -> None:
        """Track a resolution for diagnostics."""
        import time
        entry = {
            "service_type": service_type.__name__,
            "name": name,
            "success": success,
            "timestamp": time.time(),
        }
        if error:
            entry["error"] = error

        with self._resolution_lock:
            self._resolution_history.append(entry)
            if len(self._resolution_history) > self._max_history:
                self._resolution_history = self._resolution_history[-self._max_history:]
