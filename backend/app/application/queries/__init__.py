"""Application Queries for Sentinel SIEM.

Queries represent read-only operations in the CQRS pattern.
Each query is immutable and contains only filtering/pagination data.

No infrastructure dependencies.
"""

from app.application.queries.assessment import (
    GetAssessmentByIdQuery,
    ListAssessmentsQuery,
    SearchAssessmentsQuery,
    GetAssessmentsByStatusQuery,
    GetAssessmentFindingsQuery,
    GetAssessmentAssetsQuery,
    GetAssessmentStatisticsQuery,
    CountAssessmentsQuery,
    GetRecentAssessmentsQuery,
)

from app.application.queries.asset import (
    GetAssetByIdQuery,
    GetAssetByHostnameQuery,
    GetAssetByIpAddressQuery,
    ListAssetsQuery,
    SearchAssetsQuery,
    GetCriticalAssetsQuery,
    GetAssetsByTypeQuery,
    GetAssetsByOrganizationQuery,
    CountAssetsQuery,
    GetAssetFindingsQuery,
)

from app.application.queries.finding import (
    GetFindingByIdQuery,
    ListFindingsQuery,
    SearchFindingsQuery,
    GetFindingsByAssessmentQuery,
    GetFindingsByAssetQuery,
    GetCriticalFindingsQuery,
    GetOpenFindingsQuery,
    GetFindingsBySeverityQuery,
    GetFindingsByStatusQuery,
    CountFindingsQuery,
    GetFindingStatisticsQuery,
)

from app.application.queries.report import (
    GetReportByIdQuery,
    ListReportsQuery,
    SearchReportsQuery,
    GetReportsByTypeQuery,
    GetReportsByStatusQuery,
    GetPendingApprovalReportsQuery,
    GetReportsByAssessmentQuery,
    CountReportsQuery,
    GetReportStatisticsQuery,
)

from app.application.queries.plugin import (
    GetPluginByIdQuery,
    GetPluginByNameQuery,
    ListPluginsQuery,
    GetActivePluginsQuery,
    GetPluginsByStateQuery,
    CountPluginsQuery,
    GetPluginStatisticsQuery,
)

from app.application.queries.organization import (
    GetOrganizationByIdQuery,
    ListOrganizationsQuery,
    SearchOrganizationsQuery,
    GetOrganizationUsersQuery,
    GetOrganizationAssetsQuery,
    GetOrganizationLicensesQuery,
    CountOrganizationsQuery,
    GetOrganizationStatisticsQuery,
)

__all__ = [
    # Assessment
    "GetAssessmentByIdQuery",
    "ListAssessmentsQuery",
    "SearchAssessmentsQuery",
    "GetAssessmentsByStatusQuery",
    "GetAssessmentFindingsQuery",
    "GetAssessmentAssetsQuery",
    "GetAssessmentStatisticsQuery",
    "CountAssessmentsQuery",
    "GetRecentAssessmentsQuery",
    # Asset
    "GetAssetByIdQuery",
    "GetAssetByHostnameQuery",
    "GetAssetByIpAddressQuery",
    "ListAssetsQuery",
    "SearchAssetsQuery",
    "GetCriticalAssetsQuery",
    "GetAssetsByTypeQuery",
    "GetAssetsByOrganizationQuery",
    "CountAssetsQuery",
    "GetAssetFindingsQuery",
    # Finding
    "GetFindingByIdQuery",
    "ListFindingsQuery",
    "SearchFindingsQuery",
    "GetFindingsByAssessmentQuery",
    "GetFindingsByAssetQuery",
    "GetCriticalFindingsQuery",
    "GetOpenFindingsQuery",
    "GetFindingsBySeverityQuery",
    "GetFindingsByStatusQuery",
    "CountFindingsQuery",
    "GetFindingStatisticsQuery",
    # Report
    "GetReportByIdQuery",
    "ListReportsQuery",
    "SearchReportsQuery",
    "GetReportsByTypeQuery",
    "GetReportsByStatusQuery",
    "GetPendingApprovalReportsQuery",
    "GetReportsByAssessmentQuery",
    "CountReportsQuery",
    "GetReportStatisticsQuery",
    # Plugin
    "GetPluginByIdQuery",
    "GetPluginByNameQuery",
    "ListPluginsQuery",
    "GetActivePluginsQuery",
    "GetPluginsByStateQuery",
    "CountPluginsQuery",
    "GetPluginStatisticsQuery",
    # Organization
    "GetOrganizationByIdQuery",
    "ListOrganizationsQuery",
    "SearchOrganizationsQuery",
    "GetOrganizationUsersQuery",
    "GetOrganizationAssetsQuery",
    "GetOrganizationLicensesQuery",
    "CountOrganizationsQuery",
    "GetOrganizationStatisticsQuery",
]
