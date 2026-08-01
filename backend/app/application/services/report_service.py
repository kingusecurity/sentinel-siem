"""Report Application Service for Sentinel SIEM.

Orchestrates report operations.
No infrastructure dependencies.

Example:
    service = ReportService(
        report_repo=report_repo,
        event_publisher=event_publisher
    )
    report_id = await service.create_report(command)
"""

from __future__ import annotations

from typing import Any

from app.application.common.result import Result, ResultFactory
from app.application.common.pagination import PaginationParams, PagedResult
from app.application.commands.report import (
    CreateReportCommand,
    GenerateReportCommand,
    ApproveReportCommand,
    DistributeReportCommand,
    DeleteReportCommand,
    UpdateReportCommand,
)
from app.application.queries.report import (
    GetReportByIdQuery,
    ListReportsQuery,
    SearchReportsQuery,
    GetPendingApprovalReportsQuery,
)
from app.domain.entities.report import Report, ReportId
from app.domain.value_objects.report_type import ReportType
from app.domain.repositories.report_repository import ReportRepository
from app.domain.events.publisher import EventPublisher
from app.domain.services.report_generation import ReportGenerationService


class ReportService:
    """Application service for report operations.

    Responsibilities:
    - Coordinate repository access
    - Coordinate domain services
    - Publish events
    - Handle transactions
    """

    def __init__(
        self,
        report_repo: ReportRepository,
        event_publisher: EventPublisher,
    ) -> None:
        """Initialize the service.

        Args:
            report_repo: The report repository port.
            event_publisher: The event publisher port.
        """
        self._report_repo = report_repo
        self._event_publisher = event_publisher
        self._generation_service = ReportGenerationService()

    async def create_report(
        self, command: CreateReportCommand
    ) -> Result[str]:
        """Create a new report.

        Args:
            command: The create report command.

        Returns:
            Result with the report ID.
        """
        try:
            # Parse report type
            report_type_map = {
                "compliance": ReportType.compliance(),
                "executive": ReportType.executive(),
                "technical": ReportType.technical(),
                "incident": ReportType.incident(),
                "summary": ReportType.summary(),
            }
            report_type = report_type_map.get(
                command.report_type.lower(), ReportType.summary()
            )

            # Create domain entity
            from app.domain.common.identifier import Identifier
            assessment_id = Identifier.from_value(command.assessment_id) if command.assessment_id else None

            report = Report.create(
                title=command.title,
                report_type=report_type,
                assessment_id=assessment_id,
            )

            # Save to repository
            await self._report_repo.save(report)

            return ResultFactory.ok(str(report.id))

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def generate_report(
        self, command: GenerateReportCommand
    ) -> Result[None]:
        """Generate report content.

        Args:
            command: The generate report command.

        Returns:
            Result indicating success or failure.
        """
        try:
            report_id = ReportId.from_value(command.report_id)
            report = await self._report_repo.find_by_id(report_id)

            if report is None:
                return ResultFactory.fail(f"Report not found: {command.report_id}")

            # Generate content (simplified - in real implementation would load assessment data)
            content = {
                "title": report.title,
                "executive_summary": "This is a generated report.",
                "sections": [],
                "statistics": {},
            }

            report.generate(content)
            await self._report_repo.save(report)

            events = report.collect_events()
            for event in events:
                await self._event_publisher.publish(event)

            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def approve_report(
        self, command: ApproveReportCommand
    ) -> Result[None]:
        """Approve a report.

        Args:
            command: The approve report command.

        Returns:
            Result indicating success or failure.
        """
        try:
            report_id = ReportId.from_value(command.report_id)
            report = await self._report_repo.find_by_id(report_id)

            if report is None:
                return ResultFactory.fail(f"Report not found: {command.report_id}")

            from app.domain.common.identifier import Identifier
            approver_id = Identifier.from_value(command.approver_id)
            report.approve(approver_id)

            await self._report_repo.save(report)
            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def distribute_report(
        self, command: DistributeReportCommand
    ) -> Result[None]:
        """Distribute a report.

        Args:
            command: The distribute report command.

        Returns:
            Result indicating success or failure.
        """
        try:
            report_id = ReportId.from_value(command.report_id)
            report = await self._report_repo.find_by_id(report_id)

            if report is None:
                return ResultFactory.fail(f"Report not found: {command.report_id}")

            report.distribute()
            await self._report_repo.save(report)

            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def delete_report(
        self, command: DeleteReportCommand
    ) -> Result[None]:
        """Delete a report.

        Args:
            command: The delete report command.

        Returns:
            Result indicating success or failure.
        """
        try:
            report_id = ReportId.from_value(command.report_id)
            await self._report_repo.delete(report_id)
            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def get_report(
        self, query: GetReportByIdQuery
    ) -> Result[dict | None]:
        """Get a report by ID.

        Args:
            query: The get report query.

        Returns:
            Result with the report data.
        """
        try:
            report_id = ReportId.from_value(query.report_id)
            report = await self._report_repo.find_by_id(report_id)

            if report is None:
                return ResultFactory.ok(None)

            data = {
                "id": str(report.id),
                "title": report.title,
                "report_type": report.report_type.value,
                "status": report.status,
                "is_approved": report.is_approved,
                "assessment_id": str(report.assessment_id) if report.assessment_id else None,
                "content": report.content,
                "generated_at": report.generated_at.isoformat() if report.generated_at else None,
                "distributed_at": report.distributed_at.isoformat() if report.distributed_at else None,
                "created_at": report.created_at.isoformat(),
            }

            return ResultFactory.ok(data)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def list_reports(
        self, query: ListReportsQuery
    ) -> Result[PagedResult[dict]]:
        """List reports with pagination.

        Args:
            query: The list reports query.

        Returns:
            Result with paginated reports.
        """
        try:
            reports = []
            async for report in self._report_repo.find_all():
                reports.append({
                    "id": str(report.id),
                    "title": report.title,
                    "report_type": report.report_type.value,
                    "status": report.status,
                    "is_approved": report.is_approved,
                    "created_at": report.created_at.isoformat(),
                })

            start = query.pagination.offset
            end = start + query.pagination.page_size
            paginated = reports[start:end]

            result = PagedResult(
                items=paginated,
                total=len(reports),
                params=query.pagination,
            )

            return ResultFactory.ok(result)

        except Exception as e:
            return ResultFactory.fail(str(e))
