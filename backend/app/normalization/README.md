# Normalization Engine for Sentinel SIEM

## Overview

The Normalization Engine transforms scanner output from various sources into a unified canonical format. It provides a standardized way to process, validate, enrich, and normalize security findings from different scanners.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                  Normalization Engine                       │
├─────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐        │
│  │   Adapters  │  │   Engine    │  │  Validation │        │
│  │             │  │             │  │             │        │
│  │  ┌───────┐  │  │  ┌───────┐  │  │  ┌───────┐  │        │
│  │  │ Nmap  │  │  │  │Normal.│  │  │  │Schema │  │        │
│  │  ├───────┤  │  │  ├───────┤  │  │  ├───────┤  │        │
│  │  │Nuclei │  │  │  │Dispat.│  │  │  │Integ. │  │        │
│  │  ├───────┤  │  │  ├───────┤  │  │  ├───────┤  │        │
│  │  │ Zap   │  │  │  │Regist.│  │  │  │Dupl.  │  │        │
│  │  ├───────┤  │  │  ├───────┤  │  │  └───────┘  │        │
│  │  │Semgr. │  │  │  │Valid. │  │  └─────────────┘        │
│  │  ├───────┤  │  │  ├───────┤  │                         │
│  │  │Generic│  │  │  │Pipeln.│  │                         │
│  │  └───────┘  │  │  └───────┘  │                         │
│  └─────────────┘  └─────────────┘                         │
├─────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐        │
│  │  Mapping    │  │ Enrichment  │  │   Events    │        │
│  │             │  │             │  │             │        │
│  │  ┌───────┐  │  │  ┌───────┐  │  │  ┌───────┐  │        │
│  │  │Sever. │  │  │  │Refer. │  │  │  │Events │  │        │
│  │  ├───────┤  │  │  ├───────┤  │  │  ├───────┤  │        │
│  │  │Proto. │  │  │  │ CVE   │  │  │  │Publ.  │  │        │
│  │  ├───────┤  │  │  ├───────┤  │  │  └───────┘  │        │
│  │  │Serv.  │  │  │  │ CWE   │  │  └─────────────┘        │
│  │  ├───────┤  │  │  ├───────┤  │                         │
│  │  │ CVE   │  │  │  │ CVSS  │  │                         │
│  │  ├───────┤  │  │  ├───────┤  │                         │
│  │  │ CWE   │  │  │  │ Tags  │  │                         │
│  │  └───────┘  │  │  └───────┘  │                         │
│  └─────────────┘  └─────────────┘                         │
└─────────────────────────────────────────────────────────────┘
```

## Components

### 1. Canonical Models

Core data models for normalized findings:

```python
from app.normalization.canonical import (
    CanonicalFinding,
    Asset,
    Evidence,
    Reference,
    Remediation,
    Severity,
    Confidence,
)

# Create a finding
finding = CanonicalFinding(
    finding_id="uuid",
    scanner_id="nmap",
    title="Open Port",
    description="Port 80 is open",
    severity=Severity.HIGH,
    confidence=Confidence.HIGH,
    asset=Asset(
        asset_type=AssetType.HOST,
        value="192.168.1.1",
    ),
    evidence=[
        Evidence(
            evidence_type="port_scan",
            description="Port 80/tcp open",
            source="nmap",
        )
    ],
)
```

### 2. Adapters

Scanner-specific normalization adapters:

```python
from app.normalization.adapters import (
    NmapAdapter,
    NucleiAdapter,
    NiktoAdapter,
    ZapAdapter,
    SemgrepAdapter,
    GenericAdapter,
)

# Normalize Nmap output
adapter = NmapAdapter()
findings = await adapter.normalize(nmap_output)

# Normalize Nuclei output
adapter = NucleiAdapter()
findings = await adapter.normalize(nuclei_output)
```

### 3. Engine

Core normalization engine:

```python
from app.normalization.engine import NormalizationEngine

# Initialize engine
engine = NormalizationEngine()

# Normalize scanner output
findings = await engine.normalize(
    scanner_id="nmap",
    raw_output=nmap_output,
    context={"target": "192.168.1.0/24"},
    validate=True,
    enrich=True,
)

# Batch normalization
findings = await engine.normalize_batch([
    {"scanner_id": "nmap", "raw_output": nmap_output},
    {"scanner_id": "nuclei", "raw_output": nuclei_output},
])
```

### 4. Registry

Adapter registry for managing scanners:

```python
from app.normalization.engine import AdapterRegistry

# Create registry
registry = AdapterRegistry()

# Register adapters
registry.register(NmapAdapter())
registry.register(NucleiAdapter())
registry.register(ZapAdapter())

# Get adapter
adapter = registry.get("nmap")

# List adapters
adapters = registry.list_adapters()

# Find adapter for output
adapter = registry.find_adapter_for_output(raw_output)
```

### 5. Mapping

Mapping utilities for normalization:

```python
from app.normalization.mapping import (
    SeverityMapper,
    ProtocolMapper,
    ServiceMapper,
    CVEMapper,
    CWEMapper,
)

# Map severity
mapper = SeverityMapper()
severity = mapper.map("high")  # Returns Severity.HIGH

# Map protocol
mapper = ProtocolMapper()
protocol = mapper.map("tcp")  # Returns "tcp"

# Validate CVE
mapper = CVEMapper()
is_valid = mapper.validate("CVE-2021-44228")

# Get CWE name
mapper = CWEMapper()
name = mapper.get_name("CWE-79")  # Returns "Cross-site Scripting (XSS)"
```

### 6. Enrichment

Finding enrichment utilities:

```python
from app.normalization.enrichment import (
    ReferenceEnricher,
    CVEEnricher,
    CWEEnricher,
    CVSSEnricher,
    TagEnricher,
)

# Enrich with references
enricher = ReferenceEnricher()
finding = await enricher.enrich(finding)

# Enrich with CVE data
enricher = CVEEnricher()
finding = await enricher.enrich(finding)

# Enrich with tags
enricher = TagEnricher()
finding = await enricher.enrich(finding)
```

### 7. Validation

Finding validation utilities:

```python
from app.normalization.validation import (
    SchemaValidator,
    IntegrityValidator,
    DuplicateDetector,
)

# Validate schema
validator = SchemaValidator()
result = validator.validate(finding)

# Verify integrity
validator = IntegrityValidator()
checksum = validator.calculate_checksum(finding)
result = validator.verify_integrity(finding, checksum)

# Detect duplicates
detector = DuplicateDetector()
duplicates = detector.find_duplicates(findings)
unique_findings = detector.deduplicate(findings)
```

### 8. Events

Normalization events:

```python
from app.normalization.events import (
    NormalizationStartedEvent,
    NormalizationCompletedEvent,
    FindingNormalizedEvent,
    EventPublisher,
)

# Create event
event = NormalizationStartedEvent(
    scanner_id="nmap",
    finding_count=100,
)

# Publish event
publisher = EventPublisher()
publisher.subscribe(handler)
publisher.publish(event)
```

### 9. Metrics

Normalization metrics:

```python
from app.normalization.metrics import NormalizationMetrics

# Record metrics
metrics = NormalizationMetrics()
metrics.record_normalization(
    scanner_id="nmap",
    finding_count=100,
    duration_ms=50.0,
    valid_count=95,
    invalid_count=5,
)

# Get statistics
stats = metrics.get_statistics("nmap")
```

## Usage Examples

### Basic Normalization

```python
from app.normalization.engine import NormalizationEngine
from app.normalization.adapters import NmapAdapter

# Initialize
engine = NormalizationEngine()
engine.register_adapter(NmapAdapter())

# Normalize
nmap_output = {
    "hosts": [
        {
            "ip": "192.168.1.1",
            "ports": [
                {"port": 80, "protocol": "tcp", "state": "open"},
                {"port": 443, "protocol": "tcp", "state": "open"},
            ],
        }
    ]
}

findings = await engine.normalize("nmap", nmap_output)
print(f"Normalized {len(findings)} findings")
```

### Custom Adapter

```python
from app.normalization.adapters.base import BaseAdapter
from app.normalization.canonical import CanonicalFinding, Severity

class MyScannerAdapter(BaseAdapter):
    @property
    def scanner_id(self) -> str:
        return "myscanner"

    @property
    def scanner_name(self) -> str:
        return "My Custom Scanner"

    async def normalize(self, raw_output, context=None):
        # Custom normalization logic
        findings = []
        for item in raw_output.get("results", []):
            finding = CanonicalFinding(
                finding_id=str(uuid.uuid4()),
                scanner_id=self.scanner_id,
                title=item["title"],
                severity=Severity.HIGH,
            )
            findings.append(finding)
        return findings

    def supports_output(self, raw_output):
        return "results" in raw_output

# Register and use
engine.register_adapter(MyScannerAdapter())
findings = await engine.normalize("myscanner", raw_output)
```

### Batch Processing

```python
from app.normalization.engine import NormalizationEngine

engine = NormalizationEngine()

# Batch normalization
items = [
    {"scanner_id": "nmap", "raw_output": nmap_output},
    {"scanner_id": "nuclei", "raw_output": nuclei_output},
    {"scanner_id": "zap", "raw_output": zap_output},
]

findings = await engine.normalize_batch(items)
print(f"Total findings: {len(findings)}")
```

### Validation Pipeline

```python
from app.normalization.validation import (
    SchemaValidator,
    IntegrityValidator,
    DuplicateDetector,
)

# Validate all findings
schema_validator = SchemaValidator()
integrity_validator = IntegrityValidator()
duplicate_detector = DuplicateDetector()

# Schema validation
schema_result = schema_validator.validate_batch(findings)
print(f"Valid: {schema_result['valid']}, Invalid: {schema_result['invalid']}")

# Integrity check
checksums = {f.finding_id: integrity_validator.calculate_checksum(f) for f in findings}
integrity_result = integrity_validator.batch_verify(findings, checksums)

# Duplicate detection
unique_findings = duplicate_detector.deduplicate(findings)
stats = duplicate_detector.get_statistics(findings)
print(f"Unique: {stats['unique_findings']}, Duplicates: {stats['total_duplicates']}")
```

## File Structure

```
normalization/
├── __init__.py
├── canonical/
│   ├── __init__.py
│   ├── severity.py
│   ├── confidence.py
│   ├── evidence.py
│   ├── reference.py
│   ├── remediation.py
│   ├── asset.py
│   └── finding.py
├── adapters/
│   ├── __init__.py
│   ├── base.py
│   ├── nmap.py
│   ├── nuclei.py
│   ├── nikto.py
│   ├── zap.py
│   ├── semgrep.py
│   └── generic.py
├── engine/
│   ├── __init__.py
│   ├── registry.py
│   ├── dispatcher.py
│   ├── normalizer.py
│   ├── validator.py
│   └── pipeline.py
├── mapping/
│   ├── __init__.py
│   ├── severity_mapper.py
│   ├── protocol_mapper.py
│   ├── service_mapper.py
│   ├── cve_mapper.py
│   └── cwe_mapper.py
├── enrichment/
│   ├── __init__.py
│   ├── references.py
│   ├── cve.py
│   ├── cwe.py
│   ├── cvss.py
│   └── tags.py
├── validation/
│   ├── __init__.py
│   ├── schema.py
│   ├── integrity.py
│   └── duplicate.py
├── events/
│   ├── __init__.py
│   ├── normalization_events.py
│   └── publisher.py
├── metrics/
│   ├── __init__.py
│   └── metrics.py
└── README.md
```

## Best Practices

1. **Adapter Development**
   - Extend `BaseAdapter` for new scanners
   - Implement `normalize()` and `supports_output()` methods
   - Handle edge cases and missing data gracefully

2. **Validation**
   - Always validate findings before storage
   - Use integrity checks for data tampering detection
   - Implement duplicate detection to avoid redundant findings

3. **Enrichment**
   - Enrich findings with CVE/CWE references
   - Add relevant tags for categorization
   - Calculate CVSS scores when available

4. **Error Handling**
   - Log normalization errors
   - Continue processing on individual failures
   - Provide meaningful error messages

5. **Performance**
   - Use batch processing for large datasets
   - Implement caching for repeated enrichments
   - Consider async processing for I/O operations
