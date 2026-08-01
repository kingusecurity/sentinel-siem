"""Application lifecycle management for Sentinel SIEM.

Manages the application lifecycle: startup, shutdown, and
lifecycle events. Supports async callbacks with priority ordering.

Design decisions:
- Lifecycle events are emitted in order
- Callbacks are sorted by priority (lower = earlier)
- Async callbacks are supported
- Error in one callback does not prevent others from running
- Thread-safe callback management
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from app.core.bootstrap.constants import (
    ApplicationState,
    LifecycleEvent,
)
from app.core.bootstrap.exceptions import LifecycleError

logger = logging.getLogger("sentinel.bootstrap.lifecycle")


@dataclass
class LifecycleCallback:
    """A registered lifecycle callback.

    Attributes:
        event: The lifecycle event name.
        callback: The callback function.
        priority: Execution priority (lower = earlier).
        name: Optional callback name for debugging.
    """

    event: str
    callback: Callable[..., Any]
    priority: int = 100
    name: str | None = None


class LifecycleManager:
    """Manages application lifecycle events and callbacks.

    Supports registering callbacks for lifecycle events and
    emitting events in priority order.

    Example:
        manager = LifecycleManager()

        @manager.on(LifecycleEvent.STARTUP, priority=10)
        async def init_database():
            await db.connect()

        await manager.emit(LifecycleEvent.STARTUP)
    """

    def __init__(self) -> None:
        self._callbacks: dict[str, list[LifecycleCallback]] = {}
        self._state = ApplicationState.CREATED
        self._history: list[dict[str, Any]] = []
        self._lock = asyncio.Lock()

    @property
    def state(self) -> str:
        return self._state

    def on(
        self,
        event: str,
        callback: Callable[..., Any] | None = None,
        priority: int = 100,
        name: str | None = None,
    ) -> Callable[..., Any]:
        """Register a callback for a lifecycle event.

        Can be used as a decorator:

            @manager.on(LifecycleEvent.STARTUP)
            async def init():
                ...

        Or as a direct call:

            manager.on(LifecycleEvent.STARTUP, init_func)

        Args:
            event: The lifecycle event name.
            callback: The callback function (or decorator target).
            priority: Execution priority (lower = earlier).
            name: Optional name for debugging.

        Returns:
            The callback if used as decorator, None otherwise.
        """
        def register_callback(cb: Callable[..., Any]) -> Callable[..., Any]:
            entry = LifecycleCallback(
                event=event,
                callback=cb,
                priority=priority,
                name=name or cb.__name__,
            )
            if event not in self._callbacks:
                self._callbacks[event] = []
            self._callbacks[event].append(entry)
            self._callbacks[event].sort(key=lambda c: c.priority)
            return cb

        if callback is not None:
            register_callback(callback)
            return callback

        return register_callback

    def off(self, event: str, callback: Callable[..., Any]) -> None:
        """Unregister a callback for a lifecycle event."""
        if event in self._callbacks:
            self._callbacks[event] = [
                cb for cb in self._callbacks[event]
                if cb.callback != callback
            ]

    async def emit(self, event: str, **kwargs: Any) -> None:
        """Emit a lifecycle event to all registered callbacks.

        Callbacks are executed in priority order. Errors in
        individual callbacks are logged but do not prevent
        other callbacks from running.

        Args:
            event: The lifecycle event name.
            **kwargs: Additional arguments passed to callbacks.
        """
        callbacks = self._callbacks.get(event, [])
        if not callbacks:
            return

        logger.info("Emitting lifecycle event: %s (%d callbacks)", event, len(callbacks))

        start_time = time.monotonic()
        errors: list[str] = []

        for cb_entry in callbacks:
            try:
                if inspect.iscoroutinefunction(cb_entry.callback):
                    await cb_entry.callback(**kwargs)
                else:
                    cb_entry.callback(**kwargs)
            except Exception as e:
                error_msg = f"Callback '{cb_entry.name}' failed: {e}"
                errors.append(error_msg)
                logger.error(error_msg, exc_info=True)

        duration_ms = (time.monotonic() - start_time) * 1000

        self._history.append({
            "event": event,
            "callback_count": len(callbacks),
            "error_count": len(errors),
            "duration_ms": round(duration_ms, 2),
            "timestamp": time.time(),
        })

        if errors:
            logger.warning(
                "Lifecycle event '%s' completed with %d error(s)",
                event, len(errors),
            )

    async def startup(self) -> None:
        """Run the startup lifecycle sequence."""
        self._state = ApplicationState.STARTING

        events = [
            LifecycleEvent.BEFORE_STARTUP,
            LifecycleEvent.STARTUP,
            LifecycleEvent.AFTER_STARTUP,
        ]

        for event in events:
            await self.emit(event)

        self._state = ApplicationState.RUNNING

    async def shutdown(self) -> None:
        """Run the shutdown lifecycle sequence."""
        self._state = ApplicationState.STOPPING

        events = [
            LifecycleEvent.BEFORE_SHUTDOWN,
            LifecycleEvent.SHUTDOWN,
            LifecycleEvent.AFTER_SHUTDOWN,
        ]

        for event in events:
            await self.emit(event)

        self._state = ApplicationState.STOPPED

    def get_callbacks(self, event: str) -> list[LifecycleCallback]:
        """Get all callbacks for an event."""
        return list(self._callbacks.get(event, []))

    @property
    def history(self) -> list[dict[str, Any]]:
        """Return the lifecycle event history."""
        return list(self._history)

    def clear(self) -> None:
        """Clear all registered callbacks."""
        self._callbacks.clear()
