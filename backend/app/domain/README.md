# Domain Layer

Pure business logic for Sentinel SIEM with zero infrastructure dependencies.

## Philosophy

The Domain Layer is the heart of the software system. It contains:

- **Business entities** that enforce invariants
- **Value objects** that represent business concepts
- **Domain events** that capture something that happened
- **Repository ports** that define persistence contracts
- **Domain services** that contain business logic
- **Specifications** that encapsulate business rules
- **Factories** that create complex objects

## Principles

### Pure Domain

The domain layer has **zero** infrastructure dependencies:

- No FastAPI
- No SQLAlchemy
- No Redis
- No PostgreSQL
- No Docker
- No Pydantic
- No HTTP
- No JSON

### Domain-Driven Design

We follow DDD principles:

- **Entities** have identity and lifecycle
- **Value Objects** are immutable and equal by value
- **Aggregates** enforce consistency boundaries
- **Domain Events** capture state changes
- **Repository Ports** define persistence contracts

### SOLID Principles

- **Single Responsibility**: Each class has one reason to change
- **Open/Closed**: Open for extension, closed for modification
- **Liskov Substitution**: Subtypes are substitutable
- **Interface Segregation**: Many specific interfaces
- **Dependency Inversion**: Depend on abstractions

## Package Structure

```
domain/
├── common/              # Building blocks
│   ├── entity.py        # Entity base class
│   ├── aggregate.py     # AggregateRoot base class
│   ├── value_object.py  # ValueObject base class
│   ├── domain_event.py  # DomainEvent base class
│   ├── identifier.py    # Strongly typed identifiers
│   ├── specification.py # Specification pattern
│   ├── factory.py       # Factory base class
│   ├── result.py        # Result<T> type
│   ├── money.py         # Money value object
│   ├── exceptions.py    # Domain exceptions
│   └── constants.py     # Shared constants
├── entities/            # Business entities
│   ├── assessment.py    # Assessment aggregate
│   ├── asset.py         # Asset entity
│   ├── finding.py       # Finding entity
│   ├── report.py        # Report aggregate
│   ├── user.py          # User entity
│   ├── plugin.py        # Plugin aggregate
│   ├── organization.py  # Organization aggregate
│   └── license.py       # License entity
├── value_objects/       # Immutable values
│   ├── email.py         # Email address
│   ├── hostname.py      # Hostname
│   ├── ip_address.py    # IP address
│   ├── mac_address.py   # MAC address
│   ├── port.py          # Network port
│   ├── severity.py      # Severity level
│   ├── risk_score.py    # Risk score
│   ├── asset_type.py    # Asset classification
│   ├── finding_status.py # Finding status
│   ├── report_type.py   # Report type
│   └── plugin_state.py  # Plugin state
├── events/              # Domain events
│   ├── assessment_created.py
│   ├── assessment_completed.py
│   ├── finding_discovered.py
│   ├── finding_resolved.py
│   ├── report_generated.py
│   └── plugin_loaded.py
├── repositories/        # Repository ports
│   ├── assessment_repository.py
│   ├── asset_repository.py
│   ├── finding_repository.py
│   ├── report_repository.py
│   ├── plugin_repository.py
│   └── organization_repository.py
├── services/            # Domain services
│   ├── risk_calculation.py
│   ├── severity_calculation.py
│   ├── finding_correlation.py
│   └── report_generation.py
├── specifications/      # Business rules
│   ├── active_asset.py
│   ├── critical_finding.py
│   └── completed_assessment.py
└── factories/           # Object creation
    ├── assessment_factory.py
    ├── asset_factory.py
    ├── finding_factory.py
    └── report_factory.py
```

## Aggregate Roots

Aggregate roots are the consistency boundaries:

| Aggregate | Identity | Invariants |
|-----------|----------|------------|
| Assessment | AssessmentId | Must have name, cannot complete with critical findings |
| Report | ReportId | Must have title, compliance reports require approval |
| Plugin | PluginId | Must have name and version, state transitions |
| Organization | OrganizationId | Must have name, manages users and assets |

## Entities

Entities have identity and lifecycle:

| Entity | Identity | Key Business Rules |
|--------|----------|-------------------|
| Asset | AssetId | Must have hostname or IP |
| Finding | FindingId | Must have title, status transitions |
| User | UserId | Must have email, role-based permissions |
| License | LicenseId | Cannot exceed limits, expiration |

## Value Objects

Immutable values that validate themselves:

| Value Object | Validation | Properties |
|--------------|------------|------------|
| Email | RFC format | local_part, domain |
| Hostname | DNS format | fqdn, domain, subdomain |
| IPAddress | IPv4/IPv6 | is_private, is_loopback |
| MACAddress | XX:XX:XX:XX:XX:XX | vendor_prefix |
| Port | 0-65535 | is_well_known, is_privileged |
| Severity | 0-5 | label, requires_immediate_action |
| RiskScore | 0.0-100.0 | level, requires_mitigation |
| AssetType | Valid type | category, is_critical |
| FindingStatus | Valid status | is_actionable, can_transition_to |
| ReportType | Valid type | is_scheduled, requires_approval |
| PluginState | Valid state | is_operational, can_activate |

## Domain Events

Immutable events for side effects:

| Event | When | Data |
|-------|------|------|
| AssessmentCreated | Assessment created | assessment_id, name |
| AssessmentCompleted | Assessment completed | assessment_id, completed_at |
| FindingDiscovered | Finding found | finding_id, severity |
| FindingResolved | Finding resolved | finding_id, resolution |
| ReportGenerated | Report generated | report_id, report_type |
| PluginLoaded | Plugin loaded | plugin_id, name, version |

## Repository Ports

Interfaces for persistence (no implementations):

```python
class AssessmentRepository(ABC):
    @abstractmethod
    async def find_by_id(self, id: AssessmentId) -> Assessment | None: ...

    @abstractmethod
    async def save(self, assessment: Assessment) -> None: ...

    @abstractmethod
    async def find_all(self) -> AsyncIterator[Assessment]: ...
```

## Domain Services

Business logic services:

```python
class RiskCalculationService:
    def calculate_risk_score(
        self,
        findings: list[Finding],
        assets: list[Asset] | None = None,
    ) -> RiskScore: ...
```

## Specifications

Composable business rules:

```python
# Combine specifications
spec = ActiveAssetSpec() & CriticalFindingSpec()

# Use with entities
if spec.is_satisfied_by(entity):
    print("Entity matches")

# Negate
not_spec = ~OpenFindingSpec()
```

## Factories

Complex object creation:

```python
factory = AssessmentFactory()
assessment = factory.create(
    name="Q4 Audit",
    assets=[asset1, asset2]
)
```

## Result Type

Functional error handling:

```python
result = ResultFactory.ok(value)
if result.is_success:
    print(result.value)

result = ResultFactory.fail("Invalid input")
if result.is_failure:
    print(result.error)
```

## Business Invariants

Critical business rules:

1. **Assessment Completion**: Cannot complete with unresolved critical findings
2. **Report Approval**: Compliance and executive reports require approval
3. **Finding Transitions**: Status changes must follow allowed paths
4. **License Limits**: Cannot exceed user or asset limits
5. **Plugin Activation**: Error plugins require reset before activation

## Testing

The domain layer is fully testable with zero dependencies:

```python
def test_assessment_creation():
    assessment = Assessment.create(name="Test")
    assert assessment.name == "Test"
    assert assessment.is_draft

def test_severity_calculation():
    service = SeverityCalculationService()
    severity = service.calculate_cvss_severity(9.0)
    assert severity.is_critical
```
