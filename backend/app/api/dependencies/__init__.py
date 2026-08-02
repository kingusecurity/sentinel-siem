"""API Dependencies for Sentinel SIEM.

Dependency injection components.
"""

from app.api.dependencies.container import get_container, Container
from app.api.dependencies.unit_of_work import get_unit_of_work
from app.api.dependencies.services import (
    get_assessment_service,
    get_asset_service,
    get_finding_service,
    get_report_service,
    get_plugin_service,
    get_organization_service,
    get_user_service,
)
from app.api.dependencies.repositories import (
    get_assessment_repository,
    get_asset_repository,
    get_finding_repository,
    get_report_repository,
    get_plugin_repository,
    get_organization_repository,
    get_user_repository,
)
from app.api.dependencies.pagination import (
    get_pagination_params,
    get_cursor_pagination_params,
)
from app.api.dependencies.request_context import (
    get_request_context,
    RequestContext,
)

__all__ = [
    "get_container",
    "Container",
    "get_unit_of_work",
    "get_assessment_service",
    "get_asset_service",
    "get_finding_service",
    "get_report_service",
    "get_plugin_service",
    "get_organization_service",
    "get_user_service",
    "get_assessment_repository",
    "get_asset_repository",
    "get_finding_repository",
    "get_report_repository",
    "get_plugin_repository",
    "get_organization_repository",
    "get_user_repository",
    "get_pagination_params",
    "get_cursor_pagination_params",
    "get_request_context",
    "RequestContext",
]
