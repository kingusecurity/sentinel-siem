"""Lifecycle Model for Sentinel SIEM.

Scanner lifecycle management.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Callable

import structlog

logger = structlog.get_logger()


class LifecycleState(str, Enum):
    """Scanner lifecycle states."""

    CREATED = "created"
    INITIALIZING = "initializing"
    READY = "ready"
    RUNNING = "running"
    PAUSED = "paused"
    STOPPING = "stopping"
    STOPPED = "stopped"
    ERROR = "error"


class ScannerLifecycle:
    """Scanner lifecycle manager.

    Manages scanner state transitions and hooks.

    Example:
        lifecycle = ScannerLifecycle("nmap")
        lifecycle.on_ready(my_handler)
        await lifecycle.transition(LifecycleState.INITIALIZING)
    """

    def __init__(self, scanner_id: str) -> None:
        """Initialize lifecycle manager.

        Args:
            scanner_id: Scanner ID.
        """
        self._scanner_id = scanner_id
        self._state = LifecycleState.CREATED
        self._hooks: dict[LifecycleState, list[Callable[..., Any]]] = {}
        self._transition_history: list[dict[str, Any]] = []

    @property
    def state(self) -> LifecycleState:
        """Get current state."""
        return self._state

    @property
    def is_ready(self) -> bool:
        """Check if ready."""
        return self._state == LifecycleState.READY

    @property
    def is_running(self) -> bool:
        """Check if running."""
        return self._state == LifecycleState.RUNNING

    def on_state_change(
        self,
        state: LifecycleState,
        handler: Callable[..., Any],
    ) -> None:
        """Register state change handler.

        Args:
            state: Target state.
            handler: Handler function.
        """
        if state not in self._hooks:
            self._hooks[state] = []
        self._hooks[state].append(handler)

    def on_ready(self, handler: Callable[..., Any]) -> None:
        """Register ready handler.

        Args:
            handler: Handler function.
        """
        self.on_state_change(LifecycleState.READY, handler)

    def on_running(self, handler: Callable[..., Any]) -> None:
        """Register running handler.

        Args:
            handler: Handler function.
        """
        self.on_state_change(LifecycleState.RUNNING, handler)

    def on_error(self, handler: Callable[..., Any]) -> None:
        """Register error handler.

        Args:
            handler: Handler function.
        """
        self.on_state_change(LifecycleState.ERROR, handler)

    def on_stopped(self, handler: Callable[..., Any]) -> None:
        """Register stopped handler.

        Args:
            handler: Handler function.
        """
        self.on_state_change(LifecycleState.STOPPED, handler)

    async def transition(
        self,
        new_state: LifecycleState,
        reason: str = "",
    ) -> None:
        """Transition to new state.

        Args:
            new_state: New state.
            reason: Transition reason.

        Raises:
            ValueError: If transition is invalid.
        """
        old_state = self._state

        if not self._is_valid_transition(old_state, new_state):
            raise ValueError(
                f"Invalid transition: {old_state.value} -> {new_state.value}"
            )

        self._state = new_state

        # Record transition
        self._transition_history.append({
            "from": old_state.value,
            "to": new_state.value,
            "reason": reason,
        })

        logger.info(
            "lifecycle_transition",
            scanner_id=self._scanner_id,
            from_state=old_state.value,
            to_state=new_state.value,
            reason=reason,
        )

        # Execute hooks
        await self._execute_hooks(new_state)

    def _is_valid_transition(
        self,
        from_state: LifecycleState,
        to_state: LifecycleState,
    ) -> bool:
        """Check if transition is valid.

        Args:
            from_state: From state.
            to_state: To state.

        Returns:
            True if valid.
        """
        valid_transitions = {
            LifecycleState.CREATED: {
                LifecycleState.INITIALIZING,
            },
            LifecycleState.INITIALIZING: {
                LifecycleState.READY,
                LifecycleState.ERROR,
            },
            LifecycleState.READY: {
                LifecycleState.RUNNING,
                LifecycleState.STOPPING,
            },
            LifecycleState.RUNNING: {
                LifecycleState.PAUSED,
                LifecycleState.STOPPING,
                LifecycleState.ERROR,
            },
            LifecycleState.PAUSED: {
                LifecycleState.RUNNING,
                LifecycleState.STOPPING,
            },
            LifecycleState.STOPPING: {
                LifecycleState.STOPPED,
                LifecycleState.ERROR,
            },
            LifecycleState.STOPPED: set(),
            LifecycleState.ERROR: {
                LifecycleState.INITIALIZING,
                LifecycleState.STOPPING,
            },
        }
        return to_state in valid_transitions.get(from_state, set())

    async def _execute_hooks(self, state: LifecycleState) -> None:
        """Execute state hooks.

        Args:
            state: State to execute hooks for.
        """
        hooks = self._hooks.get(state, [])
        for hook in hooks:
            try:
                if callable(hook):
                    await hook() if hasattr(hook, '__await__') else hook()
            except Exception as e:
                logger.error(
                    "lifecycle_hook_error",
                    scanner_id=self._scanner_id,
                    state=state.value,
                    error=str(e),
                )

    def get_history(self) -> list[dict[str, Any]]:
        """Get transition history.

        Returns:
            List of transitions.
        """
        return self._transition_history.copy()

    def reset(self) -> None:
        """Reset to created state."""
        self._state = LifecycleState.CREATED
        self._transition_history.clear()
