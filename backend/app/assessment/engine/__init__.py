"""Assessment Engine for Sentinel SIEM.

Core engine components for assessment orchestration.
"""

from app.assessment.engine.state_machine import (
    AssessmentStateMachine,
    InvalidTransitionError,
)
from app.assessment.engine.lifecycle import AssessmentLifecycle
from app.assessment.engine.orchestrator import AssessmentOrchestrator
from app.assessment.engine.planner import ExecutionPlanner, ExecutionPlan, ExecutionTask
from app.assessment.engine.dispatcher import ExecutionDispatcher
from app.assessment.engine.coordinator import ExecutionCoordinator

__all__ = [
    # State Machine
    "AssessmentStateMachine",
    "InvalidTransitionError",
    # Lifecycle
    "AssessmentLifecycle",
    # Orchestrator
    "AssessmentOrchestrator",
    # Planner
    "ExecutionPlanner",
    "ExecutionPlan",
    "ExecutionTask",
    # Dispatcher
    "ExecutionDispatcher",
    # Coordinator
    "ExecutionCoordinator",
]
