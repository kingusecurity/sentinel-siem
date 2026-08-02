# Correlation Engine for Sentinel SIEM

## Overview

The Correlation Engine consumes Canonical Findings from the Normalization Engine and produces Correlated Findings. It merges duplicate findings from multiple scanners into single high-confidence findings while preserving evidence and provenance.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                     Correlation Engine                              │
├─────────────────────────────────────────────────────────────────────┤
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │                      Pipeline                                │   │
│  │  ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐ │   │
│  │  │ Grouping │ → │ Matching │ → │ Scoring  │ → │ Merging  │ │   │
│  │  └──────────┘   └──────────┘   └──────────┘   └──────────┘ │   │
│  └─────────────────────────────────────────────────────────────┘   │
├─────────────────────────────────────────────────────────────────────┤
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │                      Rules                                   │   │
│  │  ┌───────┐  ┌──────────┐  ┌─────────┐  ┌─────────┐        │   │
│  │  │  CVE  │  │ Software │  │ Service │  │ Network │        │   │
│  │  ├───────┤  ├──────────┤  ├─────────┤  ├─────────┤        │   │
│  │  │  Web  │  │ Finger.  │  │ Custom  │  │         │        │   │
│  │  └───────┘  └──────────┘  └─────────┘  └─────────┘        │   │
│  └─────────────────────────────────────────────────────────────┘   │
├─────────────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                │
│  │  Scoring    │  │ Enrichment  │  │ Validation  │                │
│  │             │  │             │  │             │                │
│  │ ┌─────────┐ │  │ ┌─────────┐ │  │ ┌─────────┐ │                │
│  │ │Confiden.│ │  │ │References│ │  │ │Schema   │ │                │
│  │ ├─────────┤ │  │ ├─────────┤ │  │ ├─────────┤ │                │
│  │ │Severity │ │  │ │ATT&CK   │ │  │ │Integrity│ │                │
│  │ ├─────────┤ │  │ ├─────────┤ │  │ └─────────┘ │                │
│  │ │Evidence │ │  │ │Asset    │ │  │             │                │
│  │ ├─────────┤ │  │ └─────────┘ │  │             │                │
│  │ │Similar. │ │  │             │  │             │                │
│  │ └─────────┘ │  │             │  │             │                │
│  └─────────────┘  └─────────────┘  └─────────────┘                │
└─────────────────────────────────────────────────────────────────────┘
```

## Components

### 1. Models

Core data models for correlation:

```python
from app.correlation.models import (
    CorrelatedFinding,
    CorrelationGroup,
    CorrelationRule,
    RuleMatch,
    EvidenceBundle,
    ConfidenceScore,
    ProvenanceRecord,
    ProvenanceChain,
)

# Create a correlated finding
finding = CorrelatedFinding(
    correlation_id="uuid",
    canonical_finding_ids=["finding-1", "finding-2"],
    title="SQL Injection",
    description="SQL injection vulnerability found",
    severity=Severity.HIGH,
    confidence=ConfidenceScore(score=0.85, level="high"),
    scanner_sources=["nmap", "nuclei", "zap"],
    evidence_bundle=EvidenceBundle(evidence=[...]),
    cve_ids=["CVE-2021-44228"],
)
```

### 2. Rules

Correlation rules for matching findings:

```python
from app.correlation.rules import (
    CVERule,
    SoftwareRule,
    ServiceRule,
    NetworkRule,
    WebRule,
    FingerprintRule,
    CustomRule,
    LambdaRule,
)

# CVE-based correlation
rule = CVERule()
match = rule.match(finding_a, finding_b)

# Custom rule
rule = LambdaRule(
    rule_id="custom_1",
    match_fn=lambda a, b: a.title == b.title,
    group_key_fn=lambda f: f.title,
)
```

### 3. Engine

Core correlation engine:

```python
from app.correlation.engine import CorrelationEngine

# Initialize engine
engine = CorrelationEngine()

# Correlate findings
correlated = await engine.correlate(findings)

# With options
correlated = await engine.correlate(
    findings,
    options={"similarity_threshold": 0.9},
)
```

### 4. Rules Registry

Rule management:

```python
from app.correlation.engine import RuleRegistry

# Create registry
registry = RuleRegistry.create_default()

# Register custom rule
registry.register(MyCustomRule())

# Get rules
rules = registry.get_rules(enabled_only=True)
```

### 5. Scoring

Confidence and severity scoring:

```python
from app.correlation.scoring import (
    ConfidenceScorer,
    SeverityScorer,
    EvidenceScorer,
    SimilarityScorer,
)

# Calculate confidence
scorer = ConfidenceScorer()
score = scorer.calculate(correlated_finding, source_findings)

# Calculate similarity
similarity_scorer = SimilarityScorer()
similarity = similarity_scorer.calculate_similarity(finding_a, finding_b)
```

### 6. Enrichment

Finding enrichment:

```python
from app.correlation.enrichment import (
    ReferenceEnricher,
    AttackMappingEnricher,
    AssetContextEnricher,
)

# Enrich with ATT&CK mappings
enricher = AttackMappingEnricher()
finding = await enricher.enrich(finding)
```

### 7. Validation

Finding validation:

```python
from app.correlation.validation import (
    CorrelationValidator,
    IntegrityValidator,
)

# Validate finding
validator = CorrelationValidator()
result = validator.validate(finding)

# Check integrity
integrity = IntegrityValidator()
checksum = integrity.calculate_checksum(finding)
result = integrity.verify_integrity(finding, checksum)
```

### 8. Events

Correlation events:

```python
from app.correlation.events import (
    CorrelationStartedEvent,
    CorrelationCompletedEvent,
    FindingGroupedEvent,
    FindingMergedEvent,
    EventPublisher,
)

# Subscribe to events
publisher = EventPublisher()
publisher.subscribe(handler)

# Publish event
event = CorrelationStartedEvent(input_count=100)
publisher.publish(event)
```

### 9. Metrics

Correlation metrics:

```python
from app.correlation.metrics import CorrelationMetrics

# Record metrics
metrics = CorrelationMetrics()
metrics.record_correlation(
    input_count=100,
    output_count=25,
    duration_ms=50.0,
)

# Get statistics
stats = metrics.get_statistics()
```

## Correlation Pipeline

```
Canonical Findings
       ↓
   Grouping
       ↓
 Rule Matching
       ↓
    Scoring
       ↓
Deduplication
       ↓
    Merge
       ↓
 Validation
       ↓
Correlated Findings
```

### Grouping

Findings are grouped by correlation key:
- CVE ID
- Software/Product
- Service
- Network (Host + Port)
- URL
- Fingerprint

### Rule Matching

Each rule checks if findings should be correlated:
- **CVERule**: Same CVE identifiers
- **SoftwareRule**: Same software/product
- **ServiceRule**: Same affected service
- **NetworkRule**: Same host and port
- **WebRule**: Same URL/path
- **FingerprintRule**: Matching fingerprints
- **CustomRule**: User-defined logic

### Scoring

Confidence is calculated using weighted factors:
- Scanner count (25%)
- Evidence quality (20%)
- Rule strength (15%)
- Asset context (10%)
- Reference quality (10%)
- Severity agreement (10%)
- Temporal proximity (10%)

### Deduplication

Similar findings are deduplicated:
- Title similarity
- Description similarity
- Service similarity
- Port similarity
- Evidence similarity

### Merge

Merged data includes:
- Evidence (deduplicated)
- References (deduplicated)
- CVEs/CWEs (union)
- CVSS (highest)
- Recommendations (deduplicated)
- Scanner sources (union)
- Provenance (chain)

## Extension Guide

### Creating Custom Rules

```python
from app.correlation.rules.base import BaseCorrelationRule
from app.correlation.models.correlation_rule import RuleMatch

class MyCustomRule(BaseCorrelationRule):
    def __init__(self):
        super().__init__(
            rule_id="my_rule",
            rule_name="My Custom Rule",
            description="Custom correlation logic",
            priority=75,
            weight=0.8,
        )

    @property
    def rule_type(self) -> str:
        return "custom"

    def match(self, finding_a, finding_b):
        # Custom matching logic
        if finding_a.title == finding_b.title:
            return self._create_match(finding_a, finding_b, 1.0)
        return self._create_match(finding_a, finding_b, 0.0)

    def get_group_key(self, finding):
        return f"custom:{finding.title}"
```

### Custom Confidence Scoring

```python
from app.correlation.scoring.confidence import ConfidenceScorer

class MyConfidenceScorer(ConfidenceScorer):
    def __init__(self):
        weights = {
            "my_factor": 0.5,
            "other_factor": 0.5,
        }
        super().__init__(weights=weights)

    def calculate(self, finding, findings=None):
        # Custom scoring logic
        factors = {
            "my_factor": self._my_factor(finding),
            "other_factor": self._other_factor(finding),
        }
        # ... calculate score
```

## File Structure

```
correlation/
├── __init__.py
├── models/
│   ├── __init__.py
│   ├── correlated_finding.py
│   ├── correlation_group.py
│   ├── correlation_rule.py
│   ├── evidence_bundle.py
│   ├── confidence.py
│   └── provenance.py
├── engine/
│   ├── __init__.py
│   ├── correlator.py
│   ├── matcher.py
│   ├── scorer.py
│   ├── merger.py
│   ├── deduplicator.py
│   ├── pipeline.py
│   └── registry.py
├── rules/
│   ├── __init__.py
│   ├── base.py
│   ├── cve_rule.py
│   ├── software_rule.py
│   ├── service_rule.py
│   ├── network_rule.py
│   ├── web_rule.py
│   ├── fingerprint_rule.py
│   └── custom_rule.py
├── scoring/
│   ├── __init__.py
│   ├── confidence.py
│   ├── severity.py
│   ├── evidence.py
│   └── similarity.py
├── enrichment/
│   ├── __init__.py
│   ├── references.py
│   ├── attack_mapping.py
│   └── asset_context.py
├── validation/
│   ├── __init__.py
│   ├── validator.py
│   └── integrity.py
├── events/
│   ├── __init__.py
│   ├── correlation_events.py
│   └── publisher.py
├── metrics/
│   ├── __init__.py
│   └── metrics.py
└── README.md
```

## Best Practices

1. **Rule Design**
   - Use composable rules
   - Set appropriate weights
   - Consider rule priority

2. **Scoring**
   - Calibrate weights for your environment
   - Monitor confidence distributions
   - Adjust thresholds based on false positive rates

3. **Deduplication**
   - Tune similarity thresholds
   - Monitor deduplication rates
   - Review false merges

4. **Performance**
   - Use batching for large datasets
   - Consider async processing
   - Monitor processing times

5. **Validation**
   - Always validate correlated findings
   - Use integrity checks
   - Track provenance
