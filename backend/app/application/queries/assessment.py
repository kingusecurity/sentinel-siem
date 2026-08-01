"""Assessment Queries for Sentinel SIEM.

Queries for assessment read operations.
No infrastructure dependencies.

Example:
    query = GetAssessmentByIdQuery(assessment_id="assessment-1")
    query = ListAssessmentsQuery(page=1, page_size=20)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.application.common.query import Query
from app.application.common.pagination import PaginationParams


@dataclass(frozen=True)
class GetAssessmentByIdQuery(Query[dict]):
    """Query to get an assessment by ID."""

    assessment_id: str = ""


@dataclass(frozen=True)
class ListAssessmentsQuery(Query[list[dict]]):
    """Query to list all assessments with pagination."""

    pagination: PaginationParams = field(default_factory=PaginationParams)
    status: str | None = None


@dataclass(frozen=True)
class SearchAssessmentsQuery(Query[list[dict]]):
    """Query to search assessments."""

    search_term: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetAssessmentsByStatusQuery(Query[list[dict]]):
    """Query to get assessments by status."""

    status: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetAssessmentFindingsQuery(Query[list[dict]]):
    """Query to get findings for an assessment."""

    assessment_id: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetAssessmentAssetsQuery(Query[list[dict]]):
    """Query to get assets for an assessment."""

    assessment_id: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetAssessmentStatisticsQuery(Query[dict]):
    """Query to get assessment statistics."""

    assessment_id: str = ""


@dataclass(frozen=True)
class CountAssessmentsQuery(Query[int]):
    """Query to count total assessments."""

    status: str | None = None


@dataclass(frozen=True)
class GetRecentAssessmentsQuery(Query[list[dict]]):
    """Query to get recent assessments."""

    limit: int = 10
