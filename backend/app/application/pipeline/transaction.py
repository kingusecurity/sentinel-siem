"""Transaction Pipeline for Sentinel SIEM.

Pipeline behavior for transaction management.
No infrastructure dependencies.

Example:
    pipeline = TransactionPipeline(unit_of_work)
"""

from __future__ import annotations

from typing import Any, Callable

from app.application.pipeline.validation import IPipelineBehavior
from app.application.unit_of_work.unit_of_work import IUnitOfWork


class TransactionPipeline(IPipelineBehavior):
    """Pipeline behavior for transaction management.

    Wraps command execution in a transaction.
    """

    def __init__(self, unit_of_work: IUnitOfWork) -> None:
        """Initialize the pipeline.

        Args:
            unit_of_work: The unit of work.
        """
        self._unit_of_work = unit_of_work

    async def handle(
        self,
        request: Any,
        next_handler: Callable[..., Any],
    ) -> Any:
        """Handle the request within a transaction."""
        # Only wrap commands in transactions
        from app.application.common.command import Command
        if not isinstance(request, Command):
            return await next_handler(request)

        try:
            await self._unit_of_work.begin()
            result = await next_handler(request)
            await self._unit_of_work.commit()
            return result

        except Exception as e:
            await self._unit_of_work.rollback()
            raise
