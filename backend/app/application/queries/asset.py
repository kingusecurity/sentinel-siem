"""Asset Queries for Sentinel SIEM.

Queries for asset read operations.
No infrastructure dependencies.

Example:
    query = GetAssetByIdQuery(asset_id="asset-1")
    query = ListAssetsQuery(page=1, page_size=20)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.application.common.query import Query
from app.application.common.pagination import PaginationParams


@dataclass(frozen=True)
class GetAssetByIdQuery(Query[dict]):
    """Query to get an asset by ID."""

    asset_id: str = ""


@dataclass(frozen=True)
class GetAssetByHostnameQuery(Query[dict | None]):
    """Query to get an asset by hostname."""

    hostname: str = ""


@dataclass(frozen=True)
class GetAssetByIpAddressQuery(Query[dict | None]):
    """Query to get an asset by IP address."""

    ip_address: str = ""


@dataclass(frozen=True)
class ListAssetsQuery(Query[list[dict]]):
    """Query to list all assets with pagination."""

    pagination: PaginationParams = field(default_factory=PaginationParams)
    asset_type: str | None = None


@dataclass(frozen=True)
class SearchAssetsQuery(Query[list[dict]]):
    """Query to search assets."""

    search_term: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetCriticalAssetsQuery(Query[list[dict]]):
    """Query to get all critical assets."""

    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetAssetsByTypeQuery(Query[list[dict]]):
    """Query to get assets by type."""

    asset_type: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetAssetsByOrganizationQuery(Query[list[dict]]):
    """Query to get assets by organization."""

    organization_id: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class CountAssetsQuery(Query[int]):
    """Query to count total assets."""

    asset_type: str | None = None
    is_critical: bool | None = None


@dataclass(frozen=True)
class GetAssetFindingsQuery(Query[list[dict]]):
    """Query to get findings for an asset."""

    asset_id: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)
