"""Scanner Orchestration Framework for Sentinel SIEM.

Production-ready scanner orchestration framework.
"""

__version__ = "0.5.1"

from app.scanners.core import (
    BaseScanner,
    ScannerStatus,
    ScannerCapability,
    ScannerMetadata,
    ScannerHealth,
    CapabilityType,
    Capability,
    CapabilitySet,
    CapabilityNegotiator,
    ScannerTarget,
    ScannerConfig,
    ScannerContext,
    ExecutionState,
    ExecutionPriority,
    ScannerExecution,
    ResultStatus,
    FindingSeverity,
    Finding,
    ScannerResult,
    TargetResult,
    ScannerVersion,
    ScannerResourceRequirements,
    ScannerManifest,
    LifecycleState,
    ScannerLifecycle,
)

from app.scanners.registry import (
    ScannerRegistry,
    get_registry,
    ScannerDiscovery,
    ScannerLoader,
    ScannerLoadError,
    ScannerValidator,
    ValidationResult,
)

from app.scanners.plugins import (
    PluginManager,
    PluginInfo,
    ManifestLoader,
    ManifestValidator,
    ManifestError,
    ScannerSandbox,
    SandboxConfig,
    ScannerIsolation,
    IsolationConfig,
    IsolationLevel,
)

from app.scanners.execution import (
    ExecutionScheduler,
    ExecutionDispatcher,
    ScannerWorker,
    WorkerPool,
    PriorityExecutionQueue,
    RetryPolicy,
    RetryManager,
    TimeoutConfig,
    TimeoutManager,
)

from app.scanners.pipeline import (
    Preprocessor,
    TargetFilterPreprocessor,
    TargetDeduplicator,
    TargetPrioritizer,
    TargetGrouper,
    PreprocessingPipeline,
    Postprocessor,
    FindingFilterPostprocessor,
    FindingDeduplicator,
    FindingEnricher,
    SummaryGenerator,
    PostprocessingPipeline,
    ResultNormalizer,
    ResultEnricher,
    Cvenricher,
    CWEEnricher,
    GeographicEnricher,
    ContextEnricher,
)

from app.scanners.targets import (
    TargetResolver,
    TargetValidator,
    TargetExpansionRule,
    expand_cidr,
    expand_multiple_hosts,
    expand_domain_to_subdomains,
)

from app.scanners.events import (
    ScannerEvent,
    ScannerLoadedEvent,
    ScannerStartedEvent,
    ScannerCompletedEvent,
    ScannerFailedEvent,
    ScannerTimedOutEvent,
    ScannerCancelledEvent,
    PluginInstalledEvent,
    PluginRemovedEvent,
    ScannerEventPublisher,
)

from app.scanners.health import (
    HealthCheckResult,
    ScannerHealthMonitor,
)

from app.scanners.metrics import (
    ScannerMetrics,
    ExecutionTimer,
)

__all__ = [
    # Version
    "__version__",
    # Core
    "BaseScanner",
    "ScannerStatus",
    "ScannerCapability",
    "ScannerMetadata",
    "ScannerHealth",
    "CapabilityType",
    "Capability",
    "CapabilitySet",
    "CapabilityNegotiator",
    "ScannerTarget",
    "ScannerConfig",
    "ScannerContext",
    "ExecutionState",
    "ExecutionPriority",
    "ScannerExecution",
    "ResultStatus",
    "FindingSeverity",
    "Finding",
    "ScannerResult",
    "TargetResult",
    "ScannerVersion",
    "ScannerResourceRequirements",
    "ScannerManifest",
    "LifecycleState",
    "ScannerLifecycle",
    # Registry
    "ScannerRegistry",
    "get_registry",
    "ScannerDiscovery",
    "ScannerLoader",
    "ScannerLoadError",
    "ScannerValidator",
    "ValidationResult",
    # Plugins
    "PluginManager",
    "PluginInfo",
    "ManifestLoader",
    "ManifestValidator",
    "ManifestError",
    "ScannerSandbox",
    "SandboxConfig",
    "ScannerIsolation",
    "IsolationConfig",
    "IsolationLevel",
    # Execution
    "ExecutionScheduler",
    "ExecutionDispatcher",
    "ScannerWorker",
    "WorkerPool",
    "PriorityExecutionQueue",
    "RetryPolicy",
    "RetryManager",
    "TimeoutConfig",
    "TimeoutManager",
    # Pipeline
    "Preprocessor",
    "TargetFilterPreprocessor",
    "TargetDeduplicator",
    "TargetPrioritizer",
    "TargetGrouper",
    "PreprocessingPipeline",
    "Postprocessor",
    "FindingFilterPostprocessor",
    "FindingDeduplicator",
    "FindingEnricher",
    "SummaryGenerator",
    "PostprocessingPipeline",
    "ResultNormalizer",
    "ResultEnricher",
    "Cvenricher",
    "CWEEnricher",
    "GeographicEnricher",
    "ContextEnricher",
    # Targets
    "TargetResolver",
    "TargetValidator",
    "TargetExpansionRule",
    "expand_cidr",
    "expand_multiple_hosts",
    "expand_domain_to_subdomains",
    # Events
    "ScannerEvent",
    "ScannerLoadedEvent",
    "ScannerStartedEvent",
    "ScannerCompletedEvent",
    "ScannerFailedEvent",
    "ScannerTimedOutEvent",
    "ScannerCancelledEvent",
    "PluginInstalledEvent",
    "PluginRemovedEvent",
    "ScannerEventPublisher",
    # Health
    "HealthCheckResult",
    "ScannerHealthMonitor",
    # Metrics
    "ScannerMetrics",
    "ExecutionTimer",
]
