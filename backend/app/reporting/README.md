# Reporting Engine for Sentinel SIEM

## Overview

The Reporting Engine generates professional security reports from Correlated Findings. It supports multiple report types, export formats, and customizable templates.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                      Reporting Engine                               │
├─────────────────────────────────────────────────────────────────────┤
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │                      Pipeline                                │   │
│  │  ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐ │   │
│  │  │Aggregate │ → │ Format   │ → │ Render   │ → │ Export   │ │   │
│  │  └──────────┘   └──────────┘   └──────────┘   └──────────┘ │   │
│  └─────────────────────────────────────────────────────────────┘   │
├─────────────────────────────────────────────────────────────────────┤
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │                      Services                                │   │
│  │  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐   │   │
│  │  │Reporting │  │Executive │  │Technical │  │Evidence  │   │   │
│  │  └──────────┘  └──────────┘  └──────────┘  └──────────┘   │   │
│  └─────────────────────────────────────────────────────────────┘   │
├─────────────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                │
│  │   Exports   │  │   Charts    │  │  Templates  │                │
│  │             │  │             │  │             │                │
│  │ ┌─────────┐ │  │ ┌─────────┐ │  │ ┌─────────┐ │                │
│  │ │  PDF    │ │  │ │Severity │ │  │ │Executive│ │                │
│  │ ├─────────┤ │  │ ├─────────┤ │  │ ├─────────┤ │                │
│  │ │  HTML   │ │  │ │ Trends  │ │  │ │Technical│ │                │
│  │ ├─────────┤ │  │ ├─────────┤ │  │ ├─────────┤ │                │
│  │ │  JSON   │ │  │ │ Assets  │ │  │ │ Common  │ │                │
│  │ ├─────────┤ │  │ ├─────────┤ │  │ └─────────┘ │                │
│  │ │  CSV    │ │  │ │Complian.│ │  │             │                │
│  │ ├─────────┤ │  │ ├─────────┤ │  │             │                │
│  │ │Markdown │ │  │ │Attack   │ │  │             │                │
│  │ └─────────┘ │  │ └─────────┘ │  │             │                │
│  └─────────────┘  └─────────────┘  └─────────────┘                │
└─────────────────────────────────────────────────────────────────────┘
```

## Components

### 1. Models

Core data models for reports:

```python
from app.reporting.models import (
    Report,
    ReportType,
    ReportMetadata,
    ExecutiveReport,
    TechnicalReport,
    ReportTemplate,
    BrandingConfig,
    ExportFormat,
    ExportConfig,
    ChartData,
)

# Create report
report = Report(
    metadata=ReportMetadata(
        title="Security Assessment Report",
        report_type=ReportType.EXECUTIVE,
        organization="Acme Corp",
    ),
    branding=BrandingConfig(
        company_name="Sentinel SIEM",
        logo_path="logo.png",
    ),
)
```

### 2. Services

Reporting services:

```python
from app.reporting.services import (
    ReportingService,
    ExecutiveService,
    TechnicalService,
    ExportService,
    EvidenceService,
)

# Main reporting service
service = ReportingService()

# Generate report
report = await service.generate_report(
    correlated_findings=findings,
    report_type=ReportType.EXECUTIVE,
)

# Export report
result = await service.export_report(
    report,
    ExportConfig(format=ExportFormat.PDF),
)
```

### 3. Engine

Core engine components:

```python
from app.reporting.engine import (
    ReportGenerator,
    ReportRenderer,
    ReportFormatter,
    DataAggregator,
    ReportBuilder,
)

# Generate report
generator = ReportGenerator()
report = await generator.generate(
    correlated_findings=findings,
    report_type=ReportType.TECHNICAL,
)

# Build report
report = (
    ReportBuilder()
    .with_metadata(metadata)
    .with_template(template)
    .with_executive(executive)
    .build()
)
```

### 4. Templates

Report templates:

```python
from app.reporting.templates import (
    SummaryTemplate,
    RisksTemplate,
    RecommendationsTemplate,
    FindingsTemplate,
    AssetsTemplate,
    CoverTemplate,
    TOCTemplate,
)

# Render template
template = SummaryTemplate()
content = template.render(executive_report)
```

### 5. Exports

Export handlers:

```python
from app.reporting.exports import (
    PDFExporter,
    HTMLExporter,
    JSONExporter,
    CSVExporter,
    MarkdownExporter,
)

# Export to PDF
exporter = PDFExporter()
result = await exporter.export(report, config)

# Export to HTML
exporter = HTMLExporter()
result = await exporter.export(report, config)
```

### 6. Charts

Chart data generators:

```python
from app.reporting.charts import (
    SeverityChart,
    TrendsChart,
    AssetsChart,
    ComplianceChart,
    AttackSurfaceChart,
)

# Generate severity chart
chart = SeverityChart()
chart_data = chart.generate(findings)

# Generate trends
chart = TrendsChart()
trend_data = chart.generate_risk_trend(periods, scores)
```

### 7. Validation

Report validation:

```python
from app.reporting.validation import (
    ReportValidator,
    CompletenessValidator,
    ConsistencyValidator,
)

# Validate report
validator = ReportValidator()
result = validator.validate(report)

# Check completeness
completeness = CompletenessValidator()
result = completeness.validate(report)
```

### 8. Events

Reporting events:

```python
from app.reporting.events import (
    ReportGenerationStartedEvent,
    ReportGeneratedEvent,
    ReportExportedEvent,
    EventPublisher,
)

# Subscribe to events
publisher = EventPublisher()
publisher.subscribe(handler)

# Publish event
event = ReportGeneratedEvent(report_id="123")
publisher.publish(event)
```

### 9. Metrics

Reporting metrics:

```python
from app.reporting.metrics import ReportingMetrics

# Record metrics
metrics = ReportingMetrics()
metrics.record_generation("executive", 500.0, 15)

# Get statistics
stats = metrics.get_statistics()
```

## Report Types

### Executive Report

- Executive Summary
- Business Risk Assessment
- Overall Security Score
- Critical Findings
- Top Risks
- Recommendations
- Risk Trend
- Asset Summary
- Charts

### Technical Report

- Finding Details
- Evidence
- CVEs/CWEs
- CVSS Scores
- Affected Assets
- Affected Services
- Scanner Sources
- Timeline
- Recommendations

### Compliance Report

- Framework Status
- Control Compliance
- Gap Analysis
- Remediation Status

### Asset Report

- Asset Inventory
- Finding Distribution
- Risk Scores
- Service Coverage

## Export Formats

### PDF

- Cover page
- Table of contents
- Headers/footers
- Page numbers
- Corporate branding
- Professional typography

### HTML

- Responsive design
- Interactive charts
- Print-friendly

### JSON

- Complete data export
- API-friendly format

### CSV

- Finding export
- Data analysis friendly

### Markdown

- Documentation-friendly
- Version control friendly

## Report Pipeline

```
Assessment
    ↓
Correlated Findings
    ↓
Aggregation
    ↓
Formatting
    ↓
Template Selection
    ↓
Rendering
    ↓
Export
```

## Branding

Customize reports with branding:

```python
branding = BrandingConfig(
    company_name="Your Company",
    logo_path="path/to/logo.png",
    colors={
        "primary": "#1a1a2e",
        "secondary": "#16213e",
        "accent": "#0f3460",
    },
    fonts={
        "title": "Helvetica-Bold",
        "body": "Helvetica",
    },
    footer_text="Confidential",
    watermark="DRAFT",
)
```

## File Structure

```
reporting/
├── __init__.py
├── models/
│   ├── __init__.py
│   ├── report.py
│   ├── executive_report.py
│   ├── technical_report.py
│   ├── evidence.py
│   ├── appendix.py
│   ├── chart.py
│   ├── template.py
│   └── export.py
├── services/
│   ├── __init__.py
│   ├── reporting_service.py
│   ├── executive_service.py
│   ├── technical_service.py
│   ├── export_service.py
│   └── evidence_service.py
├── engine/
│   ├── __init__.py
│   ├── generator.py
│   ├── renderer.py
│   ├── formatter.py
│   ├── aggregator.py
│   ├── builder.py
│   └── pipeline.py
├── templates/
│   ├── __init__.py
│   ├── executive/
│   │   ├── summary.py
│   │   ├── risks.py
│   │   └── recommendations.py
│   ├── technical/
│   │   ├── findings.py
│   │   ├── assets.py
│   │   └── evidence.py
│   └── common/
│       ├── cover.py
│       ├── toc.py
│       ├── footer.py
│       └── branding.py
├── exports/
│   ├── __init__.py
│   ├── pdf.py
│   ├── html.py
│   ├── json.py
│   ├── csv.py
│   └── markdown.py
├── charts/
│   ├── __init__.py
│   ├── severity.py
│   ├── trends.py
│   ├── assets.py
│   ├── compliance.py
│   └── attack_surface.py
├── validation/
│   ├── __init__.py
│   ├── validator.py
│   ├── completeness.py
│   └── consistency.py
├── events/
│   ├── __init__.py
│   ├── reporting_events.py
│   └── publisher.py
├── metrics/
│   ├── __init__.py
│   └── metrics.py
└── README.md
```

## Best Practices

1. **Report Design**
   - Use appropriate report type for audience
   - Include executive summary for non-technical stakeholders
   - Provide detailed technical data for security teams

2. **Templates**
   - Create reusable templates
   - Customize branding per organization
   - Maintain consistent styling

3. **Export**
   - Choose format based on use case
   - PDF for formal reports
   - JSON for API integration
   - CSV for data analysis

4. **Validation**
   - Always validate reports before export
   - Check completeness and consistency
   - Verify evidence links

5. **Performance**
   - Use caching for repeated generations
   - Consider async export for large reports
   - Monitor generation times
