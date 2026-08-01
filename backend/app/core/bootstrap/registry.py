"""Service registration registry for Sentinel SIEM.

Stores and manages service registrations. Thread-safe.
Supports singleton, scoped, and transient lifetimes.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any

from app.core.bootstrap.constants import Lifetime, RegistrationKind
from app.core.bootstrap.exceptions import (
    DuplicateRegistrationError,
    InvalidRegistrationError,
)
from app.core.bootstrap.interfaces import IServiceRegistration, IServiceRegistry


@dataclass
class ServiceRegistration(IServiceRegistration):
    """Concrete implementation of a service registration."""

    _service_type: type
    _implementation_type: type | None = None
    _lifetime: str = Lifetime.SINGLETON
    _name: str | None = None
    _tags: frozenset[str] = field(default_factory=frozenset)
    _factory: Any = None
    _instance: Any = None
    _kind: str = RegistrationKind.SERVICE

    @property
    def service_type(self) -> type:
        return self._service_type

    @property
    def implementation_type(self) -> type | None:
        return self._implementation_type

    @property
    def lifetime(self) -> str:
        return self._lifetime

    @property
    def name(self) -> str | None:
        return self._name

    @property
    def tags(self) -> frozenset[str]:
        return self._tags

    @property
    def factory(self) -> Any:
        return self._factory

    @property
    def instance(self) -> Any:
        return self._instance

    @property
    def kind(self) -> str:
        return self._kind


class ServiceRegistry(IServiceRegistry):
    """Thread-safe service registration registry.

    Stores registrations indexed by (service_type, name) pairs.
    Supports multiple registrations per type for resolution of
    all registrations.

    Example:
        registry = ServiceRegistry()
        registry.register(MyInterface, MyImplementation, lifetime="singleton")
        reg = registry.get_registration(MyInterface)
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # Primary index: (type, name) -> registration
        self._registrations: dict[tuple[type, str | None], ServiceRegistration] = {}
        # Secondary index: type -> list of registrations
        self._by_type: dict[type, list[ServiceRegistration]] = {}
        self._sealed = False

    def register(
        self,
        service_type: type,
        implementation_type: type | None = None,
        *,
        lifetime: str = Lifetime.SINGLETON,
        name: str | None = None,
        tags: set[str] | None = None,
    ) -> None:
        """Register a service type.

        Args:
            service_type: The interface/abstraction type.
            implementation_type: The concrete implementation (defaults to service_type).
            lifetime: Service lifetime.
            name: Optional named registration.
            tags: Optional tags.

        Raises:
            DuplicateRegistrationError: If already registered.
            InvalidRegistrationError: If registration is invalid.
        """
        if self._sealed:
            raise InvalidRegistrationError(
                "Registry is sealed", service_type=service_type
            )

        impl_type = implementation_type or service_type

        # Validate lifetime
        if lifetime not in (Lifetime.SINGLETON, Lifetime.SCOPED, Lifetime.TRANSIENT):
            raise InvalidRegistrationError(
                f"Invalid lifetime: {lifetime}",
                service_type=service_type,
            )

        # Validate implementation
        if impl_type is not service_type:
            if not isinstance(impl_type, type):
                raise InvalidRegistrationError(
                    "Implementation must be a type",
                    service_type=service_type,
                )

        key = (service_type, name)

        with self._lock:
            if key in self._registrations:
                raise DuplicateRegistrationError(service_type, name)

            registration = ServiceRegistration(
                _service_type=service_type,
                _implementation_type=impl_type,
                _lifetime=lifetime,
                _name=name,
                _tags=frozenset(tags) if tags else frozenset(),
                _kind=RegistrationKind.SERVICE,
            )

            self._registrations[key] = registration

            if service_type not in self._by_type:
                self._by_type[service_type] = []
            self._by_type[service_type].append(registration)

    def register_factory(
        self,
        service_type: type,
        factory: Any,
        *,
        lifetime: str = Lifetime.SINGLETON,
        name: str | None = None,
        tags: set[str] | None = None,
    ) -> None:
        """Register a factory function.

        Args:
            service_type: The interface type.
            factory: A callable that creates the service.
            lifetime: Service lifetime.
            name: Optional named registration.
            tags: Optional tags.
        """
        if self._sealed:
            raise InvalidRegistrationError(
                "Registry is sealed", service_type=service_type
            )

        if not callable(factory):
            raise InvalidRegistrationError(
                "Factory must be callable",
                service_type=service_type,
            )

        key = (service_type, name)

        with self._lock:
            if key in self._registrations:
                raise DuplicateRegistrationError(service_type, name)

            registration = ServiceRegistration(
                _service_type=service_type,
                _lifetime=lifetime,
                _name=name,
                _tags=frozenset(tags) if tags else frozenset(),
                _factory=factory,
                _kind=RegistrationKind.FACTORY,
            )

            self._registrations[key] = registration

            if service_type not in self._by_type:
                self._by_type[service_type] = []
            self._by_type[service_type].append(registration)

    def register_instance(
        self,
        service_type: type,
        instance: Any,
        *,
        name: str | None = None,
        tags: set[str] | None = None,
    ) -> None:
        """Register a pre-built instance.

        Args:
            service_type: The interface type.
            instance: The pre-built instance.
            name: Optional named registration.
            tags: Optional tags.
        """
        if self._sealed:
            raise InvalidRegistrationError(
                "Registry is sealed", service_type=service_type
            )

        key = (service_type, name)

        with self._lock:
            if key in self._registrations:
                raise DuplicateRegistrationError(service_type, name)

            registration = ServiceRegistration(
                _service_type=service_type,
                _lifetime=Lifetime.SINGLETON,
                _name=name,
                _tags=frozenset(tags) if tags else frozenset(),
                _instance=instance,
                _kind=RegistrationKind.INSTANCE,
            )

            self._registrations[key] = registration

            if service_type not in self._by_type:
                self._by_type[service_type] = []
            self._by_type[service_type].append(registration)

    def get_registration(
        self,
        service_type: type,
        name: str | None = None,
    ) -> IServiceRegistration | None:
        """Look up a registration by type and optional name."""
        key = (service_type, name)
        with self._lock:
            return self._registrations.get(key)

    def get_all_registrations(
        self,
        service_type: type | None = None,
    ) -> list[IServiceRegistration]:
        """Get all registrations, optionally filtered by type."""
        with self._lock:
            if service_type is None:
                return list(self._registrations.values())
            return list(self._by_type.get(service_type, []))

    def has_registration(
        self,
        service_type: type,
        name: str | None = None,
    ) -> bool:
        """Check if a service is registered."""
        key = (service_type, name)
        with self._lock:
            return key in self._registrations

    def remove_registration(
        self,
        service_type: type,
        name: str | None = None,
    ) -> bool:
        """Remove a registration.

        Returns:
            True if the registration was found and removed.
        """
        if self._sealed:
            return False

        key = (service_type, name)

        with self._lock:
            registration = self._registrations.pop(key, None)
            if registration is None:
                return False

            if service_type in self._by_type:
                try:
                    self._by_type[service_type].remove(registration)
                except ValueError:
                    pass
                if not self._by_type[service_type]:
                    del self._by_type[service_type]

            return True

    def clear(self) -> None:
        """Remove all registrations."""
        if self._sealed:
            return
        with self._lock:
            self._registrations.clear()
            self._by_type.clear()

    def seal(self) -> None:
        """Seal the registry, preventing further modifications."""
        self._sealed = True

    @property
    def is_sealed(self) -> bool:
        """Return whether the registry is sealed."""
        return self._sealed

    @property
    def count(self) -> int:
        """Return the number of registered services."""
        with self._lock:
            return len(self._registrations)

    @property
    def types(self) -> list[type]:
        """Return all registered service types."""
        with self._lock:
            return list(self._by_type.keys())
