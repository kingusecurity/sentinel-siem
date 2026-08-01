"""Report Queries for Sentinel SIEM.

Queries for report read operations.
No infrastructure dependencies.

Example:
    query = GetReportByIdQuery(report_id="report-1")
    query = ListReportsQuery(page=1, page_size=20)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.application.common.query import Query
from app.application.common.pagination import PaginationParams


@dataclass(frozen=True)
class GetReportByIdQuery(Query[dict]):
    """Query to get a report by ID."""

    report_id: str = ""


@dataclass(frozen=True)
class ListReportsQuery(Query[list[dict]]):
    """Query to list all reports with pagination."""

    pagination: PaginationParams = field(default_factory=PaginationParams)
    report_type: str | None = None
    status: str | None = None


@dataclass(frozen=True)
class SearchReportsQuery(Query[list[dict]]):
    """Query to search reports."""

    search_term: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetReportsByTypeQuery(Query[list[dict]]):
    """Query to get reports by type."""

    report_type: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetReportsByStatusQuery(Query[list[dict]]):
    """Query to get reports by status."""

    status: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetPendingApprovalReportsQuery(Query[list[dict]]):
    """Query to get reports pending approval."""

    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetReportsByAssessmentQuery(Query[list[dict]]):
    """Query to get reports by assessment."""

    assessment_id: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class CountReportsQuery(Query[int]):
    """Query to count total reports."""

    report_type: str | None = None
    status: str | None = None


@dataclass(frozen=True)
class GetReportStatisticsQuery(Query[dict]):
    """Query to get report statistics."""

    pass
