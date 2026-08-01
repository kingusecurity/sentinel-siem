"""Application Layer for Sentinel SIEM.

Orchestrates business use cases using CQRS pattern.
Depends ONLY on the Domain layer.
No infrastructure dependencies.

This layer contains:
- Commands and Queries (CQRS)
- Use Cases
- Application Services
- DTOs and Mappers
- Ports (interfaces)
- Unit of Work
- Mediator
- Pipeline Behaviors
- Application Events
- Validators
"""

from app.application.common import (
    Command,
    Query,
    UseCase,
    QueryUseCase,
    DTO,
    Mapper,
    Result,
    ResultFactory,
    PaginationParams,
    PagedResult,
    ApplicationError,
    ValidationError,
    AuthorizationError,
    NotFoundError,
)

from app.application.commands import (
    CreateAssessmentCommand,
    StartAssessmentCommand,
    CompleteAssessmentCommand,
    RegisterAssetCommand,
    DiscoverFindingCommand,
    CreateReportCommand,
    LoadPluginCommand,
    CreateOrganizationCommand,
)

from app.application.queries import (
    GetAssessmentByIdQuery,
    ListAssessmentsQuery,
    GetAssetByIdQuery,
    ListAssetsQuery,
    GetFindingByIdQuery,
    ListFindingsQuery,
    GetReportByIdQuery,
    ListReportsQuery,
)

from app.application.handlers import (
    CommandHandler,
    QueryHandler,
)

from app.application.services import (
    AssessmentService,
    AssetService,
    FindingService,
    ReportService,
    PluginService,
)

from app.application.ports import (
    AssessmentRepositoryPort,
    AssetRepositoryPort,
    FindingRepositoryPort,
    ReportRepositoryPort,
    PluginRepositoryPort,
    OrganizationRepositoryPort,
    MessagePublisherPort,
    CachePort,
    FileStoragePort,
    AIPort,
    VulnerabilityScannerPort,
)

from app.application.unit_of_work import (
    IUnitOfWork,
    TransactionPort,
)

from app.application.mediator import (
    IMediator,
    IDispatcher,
    HandlerRegistry,
)

from app.application.pipeline import (
    IPipelineBehavior,
    AuthorizationPipeline,
    LoggingPipeline,
    PerformancePipeline,
    TransactionPipeline,
    ExceptionPipeline,
)

from app.application.events import (
    ApplicationEvent,
    AssessmentCreatedEvent,
    FindingDiscoveredEvent,
    EventPublisher,
    EventBus,
)

from app.application.validators import (
    IValidator,
    ValidationResult,
)

__all__ = [
    # Common
    "Command",
    "Query",
    "UseCase",
    "QueryUseCase",
    "DTO",
    "Mapper",
    "Result",
    "ResultFactory",
    "PaginationParams",
    "PagedResult",
    "ApplicationError",
    "ValidationError",
    "AuthorizationError",
    "NotFoundError",
    # Commands
    "CreateAssessmentCommand",
    "StartAssessmentCommand",
    "CompleteAssessmentCommand",
    "RegisterAssetCommand",
    "DiscoverFindingCommand",
    "CreateReportCommand",
    "LoadPluginCommand",
    "CreateOrganizationCommand",
    # Queries
    "GetAssessmentByIdQuery",
    "ListAssessmentsQuery",
    "GetAssetByIdQuery",
    "ListAssetsQuery",
    "GetFindingByIdQuery",
    "ListFindingsQuery",
    "GetReportByIdQuery",
    "ListReportsQuery",
    # Handlers
    "CommandHandler",
    "QueryHandler",
    # Services
    "AssessmentService",
    "AssetService",
    "FindingService",
    "ReportService",
    "PluginService",
    # Ports
    "AssessmentRepositoryPort",
    "AssetRepositoryPort",
    "FindingRepositoryPort",
    "ReportRepositoryPort",
    "PluginRepositoryPort",
    "OrganizationRepositoryPort",
    "MessagePublisherPort",
    "CachePort",
    "FileStoragePort",
    "AIPort",
    "VulnerabilityScannerPort",
    # Unit of Work
    "IUnitOfWork",
    "TransactionPort",
    # Mediator
    "IMediator",
    "IDispatcher",
    "HandlerRegistry",
    # Pipeline
    "IPipelineBehavior",
    "AuthorizationPipeline",
    "LoggingPipeline",
    "PerformancePipeline",
    "TransactionPipeline",
    "ExceptionPipeline",
    # Events
    "ApplicationEvent",
    "AssessmentCreatedEvent",
    "FindingDiscoveredEvent",
    "EventPublisher",
    "EventBus",
    # Validators
    "IValidator",
    "ValidationResult",
]
