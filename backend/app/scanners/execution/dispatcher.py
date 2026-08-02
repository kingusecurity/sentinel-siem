"""Dispatcher for Sentinel SIEM.

Scanner execution dispatching.
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable

import structlog

from app.scanners.core.scanner import BaseScanner
from app.scanners.core.context import ScannerContext
from app.scanners.core.execution import ScannerExecution, ExecutionState
from app.scanners.core.result import ScannerResult, ResultStatus
from app.scanners.execution.scheduler import ExecutionScheduler

logger = structlog.get_logger()


class ExecutionDispatcher:
    """Execution dispatcher.

    Dispatches executions to scanners.

    Example:
        dispatcher = ExecutionDispatcher(scheduler, registry)
        await dispatcher.dispatch(execution, context)
    """

    def __init__(
        self,
        scheduler: ExecutionScheduler,
        registry: Any = None,
    ) -> None:
        """Initialize dispatcher.

        Args:
            scheduler: Execution scheduler.
            registry: Scanner registry.
        """
        self._scheduler = scheduler
        self._registry = registry
        self._handlers: dict[str, Callable[..., Any]] = {}

    def set_handler(self, event: str, handler: Callable[..., Any]) -> None:
        """Set event handler.

        Args:
            event: Event name.
            handler: Handler function.
        """
        self._handlers[event] = handler

    async def dispatch(
        self,
        execution: ScannerExecution,
        context: ScannerContext,
    ) -> None:
        """Dispatch execution.

        Args:
            execution: Execution to dispatch.
            context: Execution context.
        """
        # Get scanner
        scanner = self._get_scanner(execution.scanner_id)
        if not scanner:
            execution.fail(f"Scanner not found: {execution.scanner_id}")
            return

        # Validate scanner can handle targets
        if not self._validate_targets(scanner, context):
            execution.fail("Scanner cannot handle specified targets")
            return

        # Schedule execution
        await self._scheduler.schedule(execution)

        # Set up completion handler
        self._setup_handlers(execution, scanner, context)

        logger.info(
            "execution_dispatched",
            execution_id=execution.execution_id,
            scanner_id=execution.scanner_id,
            target_count=context.target_count,
        )

    async def dispatch_batch(
        self,
        executions: list[ScannerExecution],
        contexts: list[ScannerContext],
    ) -> None:
        """Dispatch batch of executions.

        Args:
            executions: List of executions.
            contexts: List of contexts.
        """
        for execution, context in zip(executions, contexts):
            await self.dispatch(execution, context)

    def _get_scanner(self, scanner_id: str) -> BaseScanner | None:
        """Get scanner from registry.

        Args:
            scanner_id: Scanner ID.

        Returns:
            Scanner or None.
        """
        if self._registry:
            return self._registry.get(scanner_id)
        return None

    def _validate_targets(
        self,
        scanner: BaseScanner,
        context: ScannerContext,
    ) -> bool:
        """Validate scanner can handle targets.

        Args:
            scanner: Scanner.
            context: Context.

        Returns:
            True if valid.
        """
        for target in context.targets:
            if not scanner.supports_target_type(target.target_type):
                return False
        return True

    def _setup_handlers(
        self,
        execution: ScannerExecution,
        scanner: BaseScanner,
        context: ScannerContext,
    ) -> None:
        """Set up execution handlers.

        Args:
            execution: Execution.
            scanner: Scanner.
            context: Context.
        """
        async def on_complete(exec: ScannerExecution) -> None:
            await self._handle_complete(exec, scanner, context)

        async def on_fail(exec: ScannerExecution, can_retry: bool) -> None:
            await self._handle_fail(exec, scanner, context, can_retry)

        self._scheduler.set_handler("complete", on_complete)
        self._scheduler.set_handler("fail", on_fail)

    async def _handle_complete(
        self,
        execution: ScannerExecution,
        scanner: BaseScanner,
        context: ScannerContext,
    ) -> None:
        """Handle execution completion.

        Args:
            execution: Execution.
            scanner: Scanner.
            context: Context.
        """
        # Call custom handler
        handler = self._handlers.get("complete")
        if handler:
            try:
                if asyncio.iscoroutinefunction(handler):
                    await handler(execution, scanner, context)
                else:
                    handler(execution, scanner, context)
            except Exception as e:
                logger.error(
                    "completion_handler_error",
                    execution_id=execution.execution_id,
                    error=str(e),
                )

    async def _handle_fail(
        self,
        execution: ScannerExecution,
        scanner: BaseScanner,
        context: ScannerContext,
        can_retry: bool,
    ) -> None:
        """Handle execution failure.

        Args:
            execution: Execution.
            scanner: Scanner.
            context: Context.
            can_retry: Can retry.
        """
        # Call custom handler
        handler = self._handlers.get("fail")
        if handler:
            try:
                if asyncio.iscoroutinefunction(handler):
                    await handler(execution, scanner, context, can_retry)
                else:
                    handler(execution, scanner, context, can_retry)
            except Exception as e:
                logger.error(
                    "failure_handler_error",
                    execution_id=execution.execution_id,
                    error=str(e),
                )
