"""Application Handlers for Sentinel SIEM.

Handler interfaces for processing commands and queries.
No infrastructure dependencies.
"""

from app.application.handlers.command import CommandHandler, ICommandHandler
from app.application.handlers.query import QueryHandler, IQueryHandler

__all__ = [
    "CommandHandler",
    "ICommandHandler",
    "QueryHandler",
    "IQueryHandler",
]
