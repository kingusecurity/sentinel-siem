# Application Layer

Orchestrates business use cases for Sentinel SIEM using CQRS pattern.

## Philosophy

The Application Layer:

- **Orchestrates** business operations
- **Depends ONLY** on the Domain layer
- **Has NO** infrastructure dependencies
- **Uses CQRS** to separate reads from writes
- **Uses Mediator** to decouple senders from handlers
- **Uses Pipeline** for cross-cutting concerns

## Principles

### Clean Architecture

The application layer:

- Contains use cases and orchestration logic
- Defines ports (interfaces) for infrastructure
- Does not depend on frameworks or databases
- Is testable in isolation

### CQRS

Commands and Queries are separated:

- **Commands**: Change state (Create, Update, Delete)
- **Queries**: Read state (Get, List, Search)

### Dependency Inversion

- Application defines interfaces (ports)
- Infrastructure implements interfaces
- Domain entities are pure business logic

## Package Structure

```
application/
├── common/              # Building blocks
│   ├── command.py       # Command base class
│   ├── query.py         # Query base class
│   ├── use_case.py      # Use case base class
│   ├── dto.py           # Data Transfer Objects
│   ├── mapper.py        # DTO mappers
│   ├── result.py        # Result<T> type
│   ├── pagination.py    # Pagination abstractions
│   ├── constants.py     # Application constants
│   ├── exceptions.py    # Application exceptions
│   └── interfaces.py    # Base interfaces
├── commands/            # State-changing operations
│   ├── assessment.py    # Assessment commands
│   ├── asset.py         # Asset commands
│   ├── finding.py       # Finding commands
│   ├── report.py        # Report commands
│   ├── plugin.py        # Plugin commands
│   └── organization.py  # Organization commands
├── queries/             # Read-only operations
│   ├── assessment.py    # Assessment queries
│   ├── asset.py         # Asset queries
│   ├── finding.py       # Finding queries
│   ├── report.py        # Report queries
│   ├── plugin.py        # Plugin queries
│   └── organization.py  # Organization queries
├── handlers/            # Handler interfaces
│   ├── command.py       # CommandHandler<T>
│   └── query.py         # QueryHandler<T>
├── services/            # Application services
│   ├── assessment_service.py
│   ├── asset_service.py
│   ├── finding_service.py
│   ├── report_service.py
│   └── plugin_service.py
├── ports/               # Infrastructure interfaces
│   ├── repositories.py  # Repository ports
│   ├── messaging.py     # Message broker ports
│   ├── storage.py       # File storage ports
│   ├── cache.py         # Cache ports
│   ├── notification.py  # Notification ports
│   ├── ai.py            # AI/ML ports
│   └── scanning.py      # Security scanning ports
├── unit_of_work/        # Transaction management
│   ├── unit_of_work.py  # Unit of Work interface
│   └── transaction.py   # Transaction interface
├── mediator/            # Mediator pattern
│   ├── mediator.py      # IMediator interface
│   ├── dispatcher.py    # IDispatcher interface
│   └── registry.py      # Handler registry
├── pipeline/            # Middleware pipeline
│   ├── validation.py    # Validation behavior
│   ├── authorization.py # Authorization behavior
│   ├── logging.py       # Logging behavior
│   ├── performance.py   # Performance monitoring
│   ├── transaction.py   # Transaction management
│   └── exception.py     # Exception handling
├── events/              # Application events
│   ├── application_event.py
│   ├── publisher.py     # Event publisher
│   └── subscriber.py    # Event subscriber
└── validators/          # Request validators
    ├── assessment.py    # Assessment validators
    ├── asset.py         # Asset validators
    ├── finding.py       # Finding validators
    └── report.py        # Report validators
```

## CQRS Pattern

### Commands

Commands represent state-changing operations:

```python
@dataclass(frozen=True)
class CreateAssessmentCommand(Command[str]):
    name: str
    description: str = ""
    asset_ids: list[str] = field(default_factory=list)
```

### Queries

Queries represent read-only operations:

```python
@dataclass(frozen=True)
class GetAssessmentByIdQuery(Query[dict]):
    assessment_id: str
```

### Handlers

Handlers process commands and queries:

```python
class CreateAssessmentHandler(CommandHandler[CreateAssessmentCommand, str]):
    async def handle(self, command: CreateAssessmentCommand) -> str:
        # Implementation
        pass
```

## Application Services

Services orchestrate business operations:

```python
class AssessmentService:
    def __init__(
        self,
        assessment_repo: AssessmentRepository,
        event_publisher: EventPublisher,
    ): ...

    async def create_assessment(
        self, command: CreateAssessmentCommand
    ) -> Result[str]: ...
```

## Ports

Ports define infrastructure contracts:

```python
class AssessmentRepositoryPort(ABC):
    @abstractmethod
    async def find_by_id(self, id: AssessmentId) -> Assessment | None: ...

    @abstractmethod
    async def save(self, assessment: Assessment) -> None: ...
```

## Unit of Work

Manages transaction boundaries:

```python
async with unit_of_work:
    assessment = await unit_of_work.assessments.find_by_id(id)
    assessment.start()
    await unit_of_work.assessments.save(assessment)
    await unit_of_work.commit()
```

## Mediator

Decouples senders from handlers:

```python
mediator = Mediator()
result = await mediator.send(CreateAssessmentCommand(name="Test"))
```

## Pipeline Behaviors

Cross-cutting concerns:

```python
pipeline = Pipeline([
    ValidationPipeline(),
    AuthorizationPipeline(),
    LoggingPipeline(),
    PerformancePipeline(),
    TransactionPipeline(),
    ExceptionPipeline(),
])
```

## Application Events

Immutable events for side effects:

```python
event = AssessmentCreatedEvent(
    assessment_id="assessment-1",
    name="Q4 Audit"
)
await event_publisher.publish(event)
```

## Validation

Request validation:

```python
class CreateAssessmentValidator(IValidator[CreateAssessmentCommand]):
    def validate(self, command: CreateAssessmentCommand) -> list[str]:
        errors = []
        if not command.name:
            errors.append("Name is required")
        return errors
```

## Result Type

Functional error handling:

```python
result = await service.create_assessment(command)
if result.is_success:
    print(f"Created: {result.value}")
else:
    print(f"Failed: {result.error}")
```

## Best Practices

1. **Keep services thin**: Orchestrate, don't implement business logic
2. **Use Result type**: Avoid exceptions for expected failures
3. **Validate early**: Use validators before domain operations
4. **Publish events**: After successful state changes
5. **Use transactions**: For consistency across aggregates
6. **Keep handlers simple**: Delegate to services
