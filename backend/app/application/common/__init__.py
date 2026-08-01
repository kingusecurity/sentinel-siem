"""Application Layer common building blocks for Sentinel SIEM.

This package provides foundational abstractions for the application layer:
- Command and Query base classes (CQRS)
- Use Case base classes
- DTOs and Mappers
- Result type for error handling
- Pagination abstractions
- Application exceptions
- Constants

All components are pure Python with zero infrastructure dependencies.
"""

from app.application.common.command import Command
from app.application.common.query import Query
from app.application.common.use_case import UseCase, QueryUseCase
from app.application.common.dto import (
    DTO,
    PaginationDTO,
    PagedResultDTO,
    ErrorDTO,
    ValidationResultDTO,
)
from app.application.common.mapper import Mapper, CommandMapper, QueryMapper
from app.application.common.result import (
    Success,
    Failure,
    Result,
    ResultFactory,
)
from app.application.common.pagination import (
    PaginationParams,
    PagedResult,
    CursorPaginationParams,
    CursorPagedResult,
)
from app.application.common.exceptions import (
    ApplicationError,
    CommandError,
    QueryError,
    ValidationError,
    AuthorizationError,
    NotFoundError,
    ConcurrencyError,
    TransactionError,
    PipelineError,
    MediatorError,
    PortError,
)
from app.application.common.interfaces import (
    IIdentifiable,
    IAuditable,
    ISoftDeletable,
    IVersioned,
    IValidatable,
    IConvertible,
)
from app.application.common.constants import (
    APPLICATION_VERSION,
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    SORT_ASC,
    SORT_DESC,
)

__all__ = [
    # CQRS
    "Command",
    "Query",
    # Use Cases
    "UseCase",
    "QueryUseCase",
    # DTOs
    "DTO",
    "PaginationDTO",
    "PagedResultDTO",
    "ErrorDTO",
    "ValidationResultDTO",
    # Mappers
    "Mapper",
    "CommandMapper",
    "QueryMapper",
    # Result
    "Success",
    "Failure",
    "Result",
    "ResultFactory",
    # Pagination
    "PaginationParams",
    "PagedResult",
    "CursorPaginationParams",
    "CursorPagedResult",
    # Exceptions
    "ApplicationError",
    "CommandError",
    "QueryError",
    "ValidationError",
    "AuthorizationError",
    "NotFoundError",
    "ConcurrencyError",
    "TransactionError",
    "PipelineError",
    "MediatorError",
    "PortError",
    # Interfaces
    "IIdentifiable",
    "IAuditable",
    "ISoftDeletable",
    "IVersioned",
    "IValidatable",
    "IConvertible",
    # Constants
    "APPLICATION_VERSION",
    "DEFAULT_PAGE_SIZE",
    "MAX_PAGE_SIZE",
    "SORT_ASC",
    "SORT_DESC",
]
