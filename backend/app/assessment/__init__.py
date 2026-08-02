"""Assessment Module for Sentinel SIEM.

Enterprise Assessment Engine for cybersecurity assessments.
"""

__version__ = "0.5.0"

from app.assessment.models import (
    Assessment,
    AssessmentState,
    AssessmentPriority,
    AssessmentType,
    AssessmentTarget,
    TargetType,
    TargetStatus,
    AssessmentProfile,
    ProfileType,
    ScannerType,
    AssessmentExecution,
    ExecutionState,
    ExecutionPhase,
    AssessmentSchedule,
    ScheduleType,
    ScheduleStatus,
    AssessmentProgress,
    AssessmentSummary,
)

from app.assessment.services import (
    AssessmentService,
    TargetService,
    ProfileService,
    ExecutionService,
    SchedulerService,
)

from app.assessment.engine import (
    AssessmentStateMachine,
    InvalidTransitionError,
    AssessmentLifecycle,
    AssessmentOrchestrator,
    ExecutionPlanner,
    ExecutionPlan,
    ExecutionTask,
    ExecutionDispatcher,
    ExecutionCoordinator,
)

from app.assessment.workflows import (
    CreateAssessmentWorkflow,
    StartAssessmentWorkflow,
    PauseAssessmentWorkflow,
    ResumeAssessmentWorkflow,
    CancelAssessmentWorkflow,
    CompleteAssessmentWorkflow,
)

from app.assessment.validation import (
    BaseValidator,
    ValidationResult,
    ProfileValidator,
    TargetValidator,
)

from app.assessment.events import (
    AssessmentEvent,
    AssessmentCreatedEvent,
    AssessmentQueuedEvent,
    AssessmentStartedEvent,
    AssessmentPausedEvent,
    AssessmentResumedEvent,
    AssessmentCompletedEvent,
    AssessmentCancelledEvent,
    AssessmentFailedEvent,
    AssessmentArchivedEvent,
    AssessmentEventPublisher,
)

from app.assessment.api import (
    AssessmentCreateDTO,
    AssessmentUpdateDTO,
    AssessmentResponseDTO,
    AssessmentListResponseDTO,
    TargetCreateDTO,
    TargetResponseDTO,
    ProfileCreateDTO,
    ProfileResponseDTO,
    ExecutionResponseDTO,
    ProgressResponseDTO,
    SummaryResponseDTO,
    ScheduleCreateDTO,
    ScheduleResponseDTO,
    AssessmentStatusDTO,
    AssessmentMapper,
)

__all__ = [
    # Version
    "__version__",
    # Models
    "Assessment",
    "AssessmentState",
    "AssessmentPriority",
    "AssessmentType",
    "AssessmentTarget",
    "TargetType",
    "TargetStatus",
    "AssessmentProfile",
    "ProfileType",
    "ScannerType",
    "AssessmentExecution",
    "ExecutionState",
    "ExecutionPhase",
    "AssessmentSchedule",
    "ScheduleType",
    "ScheduleStatus",
    "AssessmentProgress",
    "AssessmentSummary",
    # Services
    "AssessmentService",
    "TargetService",
    "ProfileService",
    "ExecutionService",
    "SchedulerService",
    # Engine
    "AssessmentStateMachine",
    "InvalidTransitionError",
    "AssessmentLifecycle",
    "AssessmentOrchestrator",
    "ExecutionPlanner",
    "ExecutionPlan",
    "ExecutionTask",
    "ExecutionDispatcher",
    "ExecutionCoordinator",
    # Workflows
    "CreateAssessmentWorkflow",
    "StartAssessmentWorkflow",
    "PauseAssessmentWorkflow",
    "ResumeAssessmentWorkflow",
    "CancelAssessmentWorkflow",
    "CompleteAssessmentWorkflow",
    # Validation
    "BaseValidator",
    "ValidationResult",
    "ProfileValidator",
    "TargetValidator",
    # Events
    "AssessmentEvent",
    "AssessmentCreatedEvent",
    "AssessmentQueuedEvent",
    "AssessmentStartedEvent",
    "AssessmentPausedEvent",
    "AssessmentResumedEvent",
    "AssessmentCompletedEvent",
    "AssessmentCancelledEvent",
    "AssessmentFailedEvent",
    "AssessmentArchivedEvent",
    "AssessmentEventPublisher",
    # API
    "AssessmentCreateDTO",
    "AssessmentUpdateDTO",
    "AssessmentResponseDTO",
    "AssessmentListResponseDTO",
    "TargetCreateDTO",
    "TargetResponseDTO",
    "ProfileCreateDTO",
    "ProfileResponseDTO",
    "ExecutionResponseDTO",
    "ProgressResponseDTO",
    "SummaryResponseDTO",
    "ScheduleCreateDTO",
    "ScheduleResponseDTO",
    "AssessmentStatusDTO",
    "AssessmentMapper",
]
