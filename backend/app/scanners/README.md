# Scanner Orchestration Framework

Enterprise-grade scanner orchestration framework for Sentinel SIEM.

## Overview

The Scanner Orchestration Framework coordinates security scanners without implementing them. It provides a robust, scalable, and extensible plugin architecture for managing scanner lifecycle, execution, and results.

### Key Features

- **Plugin Architecture**: Discover, load, and manage scanner plugins
- **Execution Orchestration**: Parallel/sequential execution with scheduling
- **Result Processing**: Preprocessing, normalization, and enrichment pipelines
- **Health Monitoring**: Real-time scanner health checks
- **Metrics Collection**: Execution metrics and performance tracking
- **Event System**: Comprehensive event publishing
- **Isolation**: Sandbox and container isolation for scanners

## Architecture

```
scanners/
├── core/           # Core models and interfaces (7 files)
├── registry/       # Scanner registry and discovery (4 files)
├── plugins/        # Plugin management (4 files)
├── execution/      # Execution orchestration (6 files)
├── pipeline/       # Processing pipelines (4 files)
├── targets/        # Target handling (3 files)
├── events/         # Event system (2 files)
├── health/         # Health monitoring (1 file)
└── metrics/        # Metrics collection (1 file)
```

## Scanner Model

Every scanner must implement:

```python
from app.scanners import BaseScanner, ScannerMetadata, ScannerHealth

class MyScanner(BaseScanner):
    @property
    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            scanner_id="my_scanner",
            name="My Scanner",
            version="1.0.0",
            supported_target_types=["single_host", "domain"],
            capabilities=[...],
        )

    async def initialize(self, config: dict) -> None:
        """Initialize scanner."""
        pass

    async def execute(self, context: ScannerContext) -> ScannerResult:
        """Execute scanner."""
        pass

    async def cleanup(self) -> None:
        """Cleanup resources."""
        pass

    async def health_check(self) -> ScannerHealth:
        """Check health."""
        return ScannerHealth(status=ScannerStatus.READY)
```

## Plugin Framework

### Installation

```python
from app.scanners import PluginManager, ScannerRegistry

registry = ScannerRegistry()
manager = PluginManager(registry)

# Install plugin
await manager.install_plugin(scanner, manifest)

# List plugins
plugins = manager.list_plugins()
```

### Manifest

```json
{
  "scanner_id": "nmap",
  "name": "Nmap Scanner",
  "version": "1.0.0",
  "description": "Network scanner",
  "min_platform_version": "0.5.0",
  "supported_target_types": ["single_host", "cidr"],
  "required_config": ["ports"],
  "capabilities": ["port_scan", "service_detection"]
}
```

## Execution Pipeline

### Scheduler

```python
from app.scanners import ExecutionScheduler

scheduler = ExecutionScheduler(max_concurrent=10)
await scheduler.start()

# Schedule execution
await scheduler.schedule(execution)
```

### Worker Pool

```python
from app.scanners import WorkerPool

pool = WorkerPool(max_workers=5)
await pool.start()

# Get worker
worker = await pool.get_worker()
result = await worker.execute(scanner, execution, context)
await pool.release_worker(worker)
```

### Retry & Timeout

```python
from app.scanners import RetryPolicy, TimeoutManager

# Retry policy
policy = RetryPolicy(
    max_retries=3,
    base_delay_seconds=1.0,
    exponential_backoff=True,
)

# Timeout manager
timeout_mgr = TimeoutManager()
await timeout_mgr.start_timeout(execution, timeout_seconds=300)
```

## Processing Pipeline

### Preprocessing

```python
from app.scanners import (
    PreprocessingPipeline,
    TargetFilterPreprocessor,
    TargetDeduplicator,
)

pipeline = PreprocessingPipeline()
pipeline.add(TargetFilterPreprocessor(allowed_types=["single_host"]))
pipeline.add(TargetDeduplicator())

context = await pipeline.process(context)
```

### Postprocessing

```python
from app.scanners import (
    PostprocessingPipeline,
    FindingFilterPostprocessor,
    FindingDeduplicator,
    SummaryGenerator,
)

pipeline = PostprocessingPipeline()
pipeline.add(FindingFilterPostprocessor(min_severity="medium"))
pipeline.add(FindingDeduplicator())
pipeline.add(SummaryGenerator())

result = await pipeline.process(result)
```

### Normalization

```python
from app.scanners import ResultNormalizer

normalizer = ResultNormalizer()
normalized = normalizer.normalize(raw_output, scanner_type="nmap", execution_id="exec-123")
```

### Enrichment

```python
from app.scanners import ResultEnricher, Cvenricher

enricher = ResultEnricher()
enricher.add_enricher("cve", Cvenricher(cvss_database))
enriched = await enricher.enrich(result)
```

## Target Handling

### Resolution

```python
from app.scanners import TargetResolver

resolver = TargetResolver()
addresses = await resolver.resolve(target)
```

### Validation

```python
from app.scanners import TargetValidator

validator = TargetValidator()
result = validator.validate(target)
```

### Expansion

```python
from app.scanners import TargetExpander, expand_cidr

expander = TargetExpander()
expander.add_rule(TargetExpansionRule(
    source_type="cidr",
    target_type="single_host",
    expand_func=expand_cidr,
))

expanded = await expander.expand(targets)
```

## Events

```python
from app.scanners import ScannerEventPublisher

publisher = ScannerEventPublisher()

# Subscribe
publisher.subscribe("scanner.started", my_handler)

# Events are published automatically
await publisher.publish_started(scanner_id, execution_id)
```

### Event Types

| Event | Description |
|-------|-------------|
| `scanner.loaded` | Scanner loaded |
| `scanner.started` | Scanner started |
| `scanner.completed` | Scanner completed |
| `scanner.failed` | Scanner failed |
| `scanner.timed_out` | Scanner timed out |
| `scanner.cancelled` | Scanner cancelled |
| `plugin.installed` | Plugin installed |
| `plugin.removed` | Plugin removed |

## Health Monitoring

```python
from app.scanners import ScannerHealthMonitor

monitor = ScannerHealthMonitor(registry)
await monitor.start()

# Check specific scanner
result = await monitor.check_scanner(scanner)

# Get unhealthy scanners
unhealthy = monitor.get_unhealthy_scanners()
```

## Metrics

```python
from app.scanners import ScannerMetrics

metrics = ScannerMetrics()

# Record execution
metrics.record_execution("nmap", duration=120.5, success=True, findings_count=5)

# Get report
report = metrics.get_report("nmap")
```

## Supported Scanner Types

Extension points for:

- Nmap (port scanning, service detection)
- Nuclei (vulnerability scanning)
- Nikto (web server scanning)
- OWASP ZAP (web application scanning)
- Semgrep (static analysis)
- SSL Scanner (certificate analysis)
- DNS Scanner (DNS enumeration)
- Cloud Scanner (cloud security)
- Subdomain Enumeration
- Future plugins

**No scanner implementations included.**

## Extension Guide

### Creating a Scanner Plugin

1. Create scanner class extending `BaseScanner`
2. Implement required methods
3. Create manifest JSON file
4. Package as Python module
5. Install via plugin manager

### Best Practices

- Use async/await for non-blocking operations
- Implement proper error handling
- Add comprehensive logging
- Include health checks
- Follow the scanner model interface
- Use the processing pipeline for result handling

## File Count

- **Core**: 7 files
- **Registry**: 4 files
- **Plugins**: 4 files
- **Execution**: 6 files
- **Pipeline**: 4 files
- **Targets**: 3 files
- **Events**: 2 files
- **Health**: 1 file
- **Metrics**: 1 file
- **Init**: 10 files
- **README**: 1 file

**Total**: 43 files
