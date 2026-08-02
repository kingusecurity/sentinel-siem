"""Common Schemas for Sentinel SIEM.

Shared response and error schemas.
"""

from app.api.schemas.common.response import (
    ResponseMeta,
    ResponseLinks,
    APIResponse,
    SuccessResponse,
    ErrorResponse,
)
from app.api.schemas.common.error import (
    ErrorDetail,
    ValidationErrorDetail,
    ProblemDetails,
)
from app.api.schemas.common.pagination import (
    PaginationMeta,
    CursorPaginationMeta,
    PaginationLinks,
)
from app.api.schemas.common.metadata import (
    ApplicationMetadata,
    VersionInfo,
    HealthStatus,
)

__all__ = [
    "ResponseMeta",
    "ResponseLinks",
    "APIResponse",
    "SuccessResponse",
    "ErrorResponse",
    "ErrorDetail",
    "ValidationErrorDetail",
    "ProblemDetails",
    "PaginationMeta",
    "CursorPaginationMeta",
    "PaginationLinks",
    "ApplicationMetadata",
    "VersionInfo",
    "HealthStatus",
]
