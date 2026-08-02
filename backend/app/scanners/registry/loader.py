"""Loader for Sentinel SIEM.

Scanner loading utilities.
"""

from __future__ import annotations

import importlib
import importlib.util
import sys
from pathlib import Path
from typing import Any, Type

import structlog

from app.scanners.core.scanner import BaseScanner

logger = structlog.get_logger()


class ScannerLoadError(Exception):
    """Scanner load error."""

    def __init__(self, message: str, scanner_id: str | None = None) -> None:
        """Initialize error.

        Args:
            message: Error message.
            scanner_id: Scanner ID.
        """
        self.scanner_id = scanner_id
        super().__init__(message)


class ScannerLoader:
    """Scanner loader.

    Loads scanner classes from various sources.

    Example:
        loader = ScannerLoader()
        scanner_class = loader.load_class("mypackage.scanners.nmap")
        scanner = loader.instantiate(scanner_class, config={"port": "1-1000"})
    """

    def __init__(self) -> None:
        """Initialize loader."""
        self._loaded_modules: dict[str, Any] = {}

    def load_class(
        self,
        module_path: str,
        class_name: str | None = None,
    ) -> Type[BaseScanner]:
        """Load scanner class from module path.

        Args:
            module_path: Module path (e.g., "mypackage.scanners.nmap").
            class_name: Class name (if None, finds BaseScanner subclass).

        Returns:
            Scanner class.

        Raises:
            ScannerLoadError: If load fails.
        """
        try:
            # Import module
            if module_path in self._loaded_modules:
                module = self._loaded_modules[module_path]
            else:
                module = importlib.import_module(module_path)
                self._loaded_modules[module_path] = module

            # Get class
            if class_name:
                scanner_class = getattr(module, class_name)
            else:
                # Find BaseScanner subclass
                scanner_class = None
                for attr_name in dir(module):
                    attr = getattr(module, attr_name)
                    if (
                        isinstance(attr, type)
                        and issubclass(attr, BaseScanner)
                        and attr is not BaseScanner
                    ):
                        scanner_class = attr
                        break

                if scanner_class is None:
                    raise ScannerLoadError(
                        f"No BaseScanner subclass found in {module_path}",
                        module_path,
                    )

            if not isinstance(scanner_class, type) or not issubclass(scanner_class, BaseScanner):
                raise ScannerLoadError(
                    f"{class_name or 'Scanner'} is not a BaseScanner subclass",
                    module_path,
                )

            return scanner_class

        except ImportError as e:
            raise ScannerLoadError(
                f"Failed to import {module_path}: {e}",
                module_path,
            ) from e
        except AttributeError as e:
            raise ScannerLoadError(
                f"Class not found in {module_path}: {e}",
                module_path,
            ) from e

    def load_from_file(
        self,
        file_path: str | Path,
        class_name: str | None = None,
    ) -> Type[BaseScanner]:
        """Load scanner class from file.

        Args:
            file_path: Python file path.
            class_name: Class name.

        Returns:
            Scanner class.

        Raises:
            ScannerLoadError: If load fails.
        """
        file_path = Path(file_path)
        if not file_path.exists():
            raise ScannerLoadError(f"File not found: {file_path}")

        module_name = f"scanner_loader_{file_path.stem}"

        spec = importlib.util.spec_from_file_location(module_name, file_path)
        if spec is None or spec.loader is None:
            raise ScannerLoadError(f"Cannot load module from {file_path}")

        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module

        try:
            spec.loader.exec_module(module)
        except Exception as e:
            raise ScannerLoadError(
                f"Failed to execute module {file_path}: {e}",
            ) from e

        # Find class
        if class_name:
            scanner_class = getattr(module, class_name, None)
            if scanner_class is None:
                raise ScannerLoadError(
                    f"Class {class_name} not found in {file_path}",
                )
        else:
            scanner_class = None
            for attr_name in dir(module):
                attr = getattr(module, attr_name)
                if (
                    isinstance(attr, type)
                    and issubclass(attr, BaseScanner)
                    and attr is not BaseScanner
                ):
                    scanner_class = attr
                    break

            if scanner_class is None:
                raise ScannerLoadError(
                    f"No BaseScanner subclass found in {file_path}",
                )

        return scanner_class

    def instantiate(
        self,
        scanner_class: Type[BaseScanner],
        config: dict[str, Any] | None = None,
    ) -> BaseScanner:
        """Instantiate scanner class.

        Args:
            scanner_class: Scanner class.
            config: Optional configuration.

        Returns:
            Scanner instance.
        """
        try:
            scanner = scanner_class()
            return scanner
        except Exception as e:
            raise ScannerLoadError(
                f"Failed to instantiate {scanner_class.__name__}: {e}",
            ) from e

    def load_and_instantiate(
        self,
        module_path: str,
        class_name: str | None = None,
        config: dict[str, Any] | None = None,
    ) -> BaseScanner:
        """Load and instantiate scanner.

        Args:
            module_path: Module path.
            class_name: Class name.
            config: Optional configuration.

        Returns:
            Scanner instance.
        """
        scanner_class = self.load_class(module_path, class_name)
        return self.instantiate(scanner_class, config)
