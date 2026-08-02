"""Discovery for Sentinel SIEM.

Scanner discovery utilities.
"""

from __future__ import annotations

import importlib
import importlib.util
import sys
from pathlib import Path
from typing import Any

import structlog

from app.scanners.core.scanner import BaseScanner

logger = structlog.get_logger()


class ScannerDiscovery:
    """Scanner discovery service.

    Discovers and loads scanner plugins.

    Example:
        discovery = ScannerDiscovery()
        scanners = await discovery.discover("/path/to/scanners")
    """

    def __init__(self) -> None:
        """Initialize discovery."""
        self._discovered: dict[str, str] = {}

    async def discover(
        self,
        path: str | Path,
        recursive: bool = True,
    ) -> list[BaseScanner]:
        """Discover scanners at path.

        Args:
            path: Path to scan.
            recursive: Scan recursively.

        Returns:
            List of discovered scanners.
        """
        path = Path(path)
        scanners: list[BaseScanner] = []

        if not path.exists():
            logger.warning("discovery_path_not_found", path=str(path))
            return scanners

        # Find all Python files
        pattern = "**/*.py" if recursive else "*.py"
        for file_path in path.glob(pattern):
            try:
                scanner = await self._load_scanner_from_file(file_path)
                if scanner:
                    scanners.append(scanner)
            except Exception as e:
                logger.error(
                    "discovery_error",
                    file=str(file_path),
                    error=str(e),
                )

        logger.info(
            "discovery_completed",
            path=str(path),
            scanners_found=len(scanners),
        )

        return scanners

    async def _load_scanner_from_file(
        self,
        file_path: Path,
    ) -> BaseScanner | None:
        """Load scanner from file.

        Args:
            file_path: Python file path.

        Returns:
            Scanner instance or None.
        """
        # Skip __init__.py and non-scanner files
        if file_path.name == "__init__.py":
            return None

        # Create module name
        module_name = f"scanner_plugin_{file_path.stem}"

        # Load module
        spec = importlib.util.spec_from_file_location(module_name, file_path)
        if spec is None or spec.loader is None:
            return None

        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module

        try:
            await spec.loader.exec_module(module)
        except Exception as e:
            logger.error(
                "module_load_error",
                file=str(file_path),
                error=str(e),
            )
            return None

        # Find scanner class
        for attr_name in dir(module):
            attr = getattr(module, attr_name)
            if (
                isinstance(attr, type)
                and issubclass(attr, BaseScanner)
                and attr is not BaseScanner
            ):
                try:
                    return attr()
                except Exception as e:
                    logger.error(
                        "scanner_instantiation_error",
                        class_name=attr_name,
                        error=str(e),
                    )

        return None

    async def discover_from_entry_points(
        self,
        group: str = "sentinel.scanners",
    ) -> list[BaseScanner]:
        """Discover scanners from entry points.

        Args:
            group: Entry point group.

        Returns:
            List of discovered scanners.
        """
        scanners: list[BaseScanner] = []

        try:
            from importlib.metadata import entry_points

            eps = entry_points()
            if hasattr(eps, 'select'):
                scanner_eps = eps.select(group=group)
            else:
                scanner_eps = eps.get(group, [])

            for ep in scanner_eps:
                try:
                    scanner_class = ep.load()
                    if isinstance(scanner_class, type) and issubclass(scanner_class, BaseScanner):
                        scanner = scanner_class()
                        scanners.append(scanner)
                        logger.info(
                            "scanner_discovered_via_entry_point",
                            name=ep.name,
                            scanner_id=scanner.scanner_id,
                        )
                except Exception as e:
                    logger.error(
                        "entry_point_load_error",
                        name=ep.name,
                        error=str(e),
                    )
        except ImportError:
            logger.debug("importlib_metadata_not_available")

        return scanners

    def get_discovered_paths(self) -> dict[str, str]:
        """Get discovered scanner paths.

        Returns:
            Dictionary of scanner_id -> file_path.
        """
        return self._discovered.copy()
