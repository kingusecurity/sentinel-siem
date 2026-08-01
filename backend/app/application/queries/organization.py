"""Organization Queries for Sentinel SIEM.

Queries for organization read operations.
No infrastructure dependencies.

Example:
    query = GetOrganizationByIdQuery(organization_id="org-1")
    query = ListOrganizationsQuery(page=1, page_size=20)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.application.common.query import Query
from app.application.common.pagination import PaginationParams


@dataclass(frozen=True)
class GetOrganizationByIdQuery(Query[dict]):
    """Query to get an organization by ID."""

    organization_id: str = ""


@dataclass(frozen=True)
class ListOrganizationsQuery(Query[list[dict]]):
    """Query to list all organizations with pagination."""

    pagination: PaginationParams = field(default_factory=PaginationParams)
    is_active: bool | None = None


@dataclass(frozen=True)
class SearchOrganizationsQuery(Query[list[dict]]):
    """Query to search organizations."""

    search_term: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetOrganizationUsersQuery(Query[list[dict]]):
    """Query to get users in an organization."""

    organization_id: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetOrganizationAssetsQuery(Query[list[dict]]):
    """Query to get assets in an organization."""

    organization_id: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetOrganizationLicensesQuery(Query[list[dict]]):
    """Query to get licenses for an organization."""

    organization_id: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class CountOrganizationsQuery(Query[int]):
    """Query to count total organizations."""

    is_active: bool | None = None


@dataclass(frozen=True)
class GetOrganizationStatisticsQuery(Query[dict]):
    """Query to get organization statistics."""

    organization_id: str = ""
