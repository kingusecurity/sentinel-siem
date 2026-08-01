"""Finding Queries for Sentinel SIEM.

Queries for finding read operations.
No infrastructure dependencies.

Example:
    query = GetFindingByIdQuery(finding_id="finding-1")
    query = ListFindingsQuery(page=1, page_size=20)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.application.common.query import Query
from app.application.common.pagination import PaginationParams


@dataclass(frozen=True)
class GetFindingByIdQuery(Query[dict]):
    """Query to get a finding by ID."""

    finding_id: str = ""


@dataclass(frozen=True)
class ListFindingsQuery(Query[list[dict]]):
    """Query to list all findings with pagination."""

    pagination: PaginationParams = field(default_factory=PaginationParams)
    status: str | None = None
    severity: str | None = None


@dataclass(frozen=True)
class SearchFindingsQuery(Query[list[dict]]):
    """Query to search findings."""

    search_term: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetFindingsByAssessmentQuery(Query[list[dict]]):
    """Query to get findings by assessment."""

    assessment_id: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetFindingsByAssetQuery(Query[list[dict]]):
    """Query to get findings by asset."""

    asset_id: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetCriticalFindingsQuery(Query[list[dict]]):
    """Query to get all critical findings."""

    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetOpenFindingsQuery(Query[list[dict]]):
    """Query to get all open findings."""

    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetFindingsBySeverityQuery(Query[list[dict]]):
    """Query to get findings by severity."""

    severity: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetFindingsByStatusQuery(Query[list[dict]]):
    """Query to get findings by status."""

    status: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class CountFindingsQuery(Query[int]):
    """Query to count total findings."""

    status: str | None = None
    severity: str | None = None


@dataclass(frozen=True)
class GetFindingStatisticsQuery(Query[dict]):
    """Query to get finding statistics."""

    assessment_id: str | None = None
    asset_id: str | None = None
