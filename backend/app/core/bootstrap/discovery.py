"""Service discovery for Sentinel SIEM.

Provides infrastructure for automatic service discovery and
registration. Scans packages and modules for services that
implement registered interfaces.

No implementations — only discovery infrastructure.
"""

from __future__ import annotations

import importlib
import inspect
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger("sentinel.bootstrap.discovery")


class ServiceDiscovery:
    """Discovers and registers services automatically.

    Scans specified packages for classes that implement
    registered interfaces.

    Example:
        discovery = ServiceDiscovery()
        discovery.add_scan_path("app.domain.services")
        discovery.add_scan_path("app.infrastructure")
        services = discovery.discover()
    """

    def __init__(self) -> None:
        self._scan_paths: list[str] = []
        self._discovered: dict[str, type] = {}
        self._interfaces: dict[type, str] = {}

    def add_scan_path(self, package_path: str) -> None:
        """Add a package path to scan for services.

        Args:
            package_path: Dotted package path (e.g., "app.domain.services").
        """
        if package_path not in self._scan_paths:
            self._scan_paths.append(package_path)

    def register_interface(
        self,
        interface_type: type,
        implementation_pattern: str = "",
    ) -> None:
        """Register an interface to discover implementations for.

        Args:
            interface_type: The interface/abstraction type.
            implementation_pattern: Naming pattern for implementations.
        """
        self._interfaces[interface_type] = implementation_pattern

    def discover(self) -> dict[str, type]:
        """Discover all services in registered scan paths.

        Returns:
            Dictionary mapping module paths to discovered classes.
        """
        self._discovered.clear()

        for package_path in self._scan_paths:
            try:
                self._discover_package(package_path)
            except Exception as e:
                logger.warning("Failed to scan package %s: %s", package_path, e)

        logger.info("Discovered %d services", len(self._discovered))
        return dict(self._discovered)

    def _discover_package(self, package_path: str) -> None:
        """Discover services in a single package."""
        try:
            package = importlib.import_module(package_path)
        except ImportError as e:
            logger.warning("Cannot import package %s: %s", package_path, e)
            return

        # Scan the package directory
        if hasattr(package, "__path__"):
            for path_str in package.__path__:
                self._scan_directory(Path(path_str), package_path)

    def _scan_directory(self, directory: Path, package_prefix: str) -> None:
        """Scan a directory for Python modules."""
        if not directory.is_dir():
            return

        for item in directory.iterdir():
            if item.is_file() and item.suffix == ".py" and item.name != "__init__.py":
                module_name = f"{package_prefix}.{item.stem}"
                self._scan_module(module_name)
            elif item.is_dir() and (item / "__init__.py").exists():
                sub_package = f"{package_prefix}.{item.name}"
                self._discover_package(sub_package)

    def _scan_module(self, module_name: str) -> None:
        """Scan a module for service classes."""
        try:
            module = importlib.import_module(module_name)
        except ImportError as e:
            logger.debug("Cannot import module %s: %s", module_name, e)
            return

        for name, obj in inspect.getmembers(module, inspect.isclass):
            if obj.__module__ != module_name:
                continue  # Skip imported classes

            # Check if it implements any registered interface
            for interface_type in self._interfaces:
                if (
                    issubclass(obj, interface_type)
                    and obj is not interface_type
                ):
                    full_name = f"{module_name}.{name}"
                    self._discovered[full_name] = obj
                    logger.debug("Discovered %s: %s", interface_type.__name__, full_name)

    @property
    def discovered(self) -> dict[str, type]:
        """Return all discovered services."""
        return dict(self._discovered)
