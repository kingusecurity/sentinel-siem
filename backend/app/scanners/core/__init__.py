"""Scanner Core for Sentinel SIEM.

Core scanner models and interfaces.
"""

from app.scanners.core.scanner import (
    BaseScanner,
    ScannerStatus,
    ScannerCapability,
    ScannerMetadata,
    ScannerHealth,
)
from app.scanners.core.capability import (
    CapabilityType,
    Capability,
    CapabilitySet,
    CapabilityNegotiator,
)
from app.scanners.core.context import (
    ScannerTarget,
    ScannerConfig,
    ScannerContext,
)
from app.scanners.core.execution import (
    ExecutionState,
    ExecutionPriority,
    ScannerExecution,
)
from app.scanners.core.result import (
    ResultStatus,
    FindingSeverity,
    Finding,
    ScannerResult,
    TargetResult,
)
from app.scanners.core.metadata import (
    ScannerVersion,
    ScannerResourceRequirements,
    ScannerManifest,
)
from app.scanners.core.lifecycle import (
    LifecycleState,
    ScannerLifecycle,
)

__all__ = [
    # Scanner
    "BaseScanner",
    "ScannerStatus",
    "ScannerCapability",
    "ScannerMetadata",
    "ScannerHealth",
    # Capability
    "CapabilityType",
    "Capability",
    "CapabilitySet",
    "CapabilityNegotiator",
    # Context
    "ScannerTarget",
    "ScannerConfig",
    "ScannerContext",
    # Execution
    "ExecutionState",
    "ExecutionPriority",
    "ScannerExecution",
    # Result
    "ResultStatus",
    "FindingSeverity",
    "Finding",
    "ScannerResult",
    "TargetResult",
    # Metadata
    "ScannerVersion",
    "ScannerResourceRequirements",
    "ScannerManifest",
    # Lifecycle
    "LifecycleState",
    "ScannerLifecycle",
]
