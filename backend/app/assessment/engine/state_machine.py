"""State Machine for Sentinel SIEM.

Assessment lifecycle state machine.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.assessment.models.assessment import (
    Assessment,
    AssessmentState,
    VALID_TRANSITIONS,
)

logger = structlog.get_logger()


class InvalidTransitionError(Exception):
    """Invalid state transition error."""

    def __init__(
        self,
        current_state: AssessmentState,
        target_state: AssessmentState,
        assessment_id: str | None = None,
    ) -> None:
        """Initialize error.

        Args:
            current_state: Current state.
            target_state: Target state.
            assessment_id: Assessment ID.
        """
        self.current_state = current_state
        self.target_state = target_state
        self.assessment_id = assessment_id
        message = f"Invalid transition: {current_state.value} -> {target_state.value}"
        if assessment_id:
            message += f" (assessment: {assessment_id})"
        super().__init__(message)


class AssessmentStateMachine:
    """Assessment state machine.

    Manages state transitions for assessments.

    Example:
        sm = AssessmentStateMachine()
        sm.transition(assessment, AssessmentState.QUEUED)
    """

    def __init__(self) -> None:
        """Initialize state machine."""
        self._transition_hooks: dict[tuple[AssessmentState, AssessmentState], list[Any]] = {}

    def can_transition(
        self,
        current_state: AssessmentState,
        target_state: AssessmentState,
    ) -> bool:
        """Check if transition is valid.

        Args:
            current_state: Current state.
            target_state: Target state.

        Returns:
            True if transition is valid.
        """
        valid_targets = VALID_TRANSITIONS.get(current_state, set())
        return target_state in valid_targets

    def get_valid_transitions(
        self,
        current_state: AssessmentState,
    ) -> set[AssessmentState]:
        """Get valid transitions from state.

        Args:
            current_state: Current state.

        Returns:
            Set of valid target states.
        """
        return VALID_TRANSITIONS.get(current_state, set())

    def transition(
        self,
        assessment: Assessment,
        target_state: AssessmentState,
        reason: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AssessmentState:
        """Execute state transition.

        Args:
            assessment: Assessment to transition.
            target_state: Target state.
            reason: Transition reason.
            metadata: Additional metadata.

        Returns:
            New state.

        Raises:
            InvalidTransitionError: If transition is invalid.
        """
        current_state = AssessmentState(assessment.state)

        if not self.can_transition(current_state, target_state):
            raise InvalidTransitionError(
                current_state=current_state,
                target_state=target_state,
                assessment_id=str(assessment.id),
            )

        # Execute pre-transition hooks
        self._execute_hooks(current_state, target_state, assessment, "pre")

        # Update state
        old_state = current_state
        assessment.state = target_state

        # Execute post-transition hooks
        self._execute_hooks(old_state, target_state, assessment, "post", reason, metadata)

        logger.info(
            "state_transition",
            assessment_id=str(assessment.id),
            old_state=old_state.value,
            new_state=target_state.value,
            reason=reason,
        )

        return target_state

    def register_hook(
        self,
        from_state: AssessmentState,
        to_state: AssessmentState,
        hook: Any,
        phase: str = "post",
    ) -> None:
        """Register transition hook.

        Args:
            from_state: Source state.
            to_state: Target state.
            hook: Hook function/callable.
            phase: Hook phase (pre or post).
        """
        key = (from_state, to_state)
        if key not in self._transition_hooks:
            self._transition_hooks[key] = []
        self._transition_hooks[key].append({"hook": hook, "phase": phase})

    def _execute_hooks(
        self,
        from_state: AssessmentState,
        to_state: AssessmentState,
        assessment: Assessment,
        phase: str,
        reason: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Execute transition hooks.

        Args:
            from_state: Source state.
            to_state: Target state.
            assessment: Assessment.
            phase: Hook phase.
            reason: Reason.
            metadata: Metadata.
        """
        key = (from_state, to_state)
        hooks = self._transition_hooks.get(key, [])

        for hook_info in hooks:
            if hook_info["phase"] == phase:
                try:
                    hook = hook_info["hook"]
                    if callable(hook):
                        hook(assessment, from_state, to_state, reason, metadata)
                except Exception as e:
                    logger.error(
                        "hook_execution_error",
                        from_state=from_state.value,
                        to_state=to_state.value,
                        error=str(e),
                    )

    def get_state_info(self, state: AssessmentState) -> dict[str, Any]:
        """Get information about a state.

        Args:
            state: State.

        Returns:
            State information.
        """
        return {
            "state": state.value,
            "valid_transitions": [s.value for s in self.get_valid_transitions(state)],
            "is_terminal": state in {
                AssessmentState.COMPLETED,
                AssessmentState.CANCELLED,
                AssessmentState.ARCHIVED,
            },
        }
