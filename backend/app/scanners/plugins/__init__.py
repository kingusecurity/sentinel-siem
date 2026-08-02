"""Scanner Plugins for Sentinel SIEM.

Plugin management and isolation.
"""

from app.scanners.plugins.manager import PluginManager, PluginInfo
from app.scanners.plugins.manifest import (
    ManifestLoader,
    ManifestValidator,
    ManifestError,
)
from app.scanners.plugins.sandbox import ScannerSandbox, SandboxConfig
from app.scanners.plugins.isolation import (
    ScannerIsolation,
    IsolationConfig,
    IsolationLevel,
)

__all__ = [
    # Manager
    "PluginManager",
    "PluginInfo",
    # Manifest
    "ManifestLoader",
    "ManifestValidator",
    "ManifestError",
    # Sandbox
    "ScannerSandbox",
    "SandboxConfig",
    # Isolation
    "ScannerIsolation",
    "IsolationConfig",
    "IsolationLevel",
]
