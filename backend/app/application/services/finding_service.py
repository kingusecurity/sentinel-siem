"""Finding Application Service for Sentinel SIEM.

Orchestrates finding operations.
No infrastructure dependencies.

Example:
    service = FindingService(
        finding_repo=finding_repo,
        event_publisher=event_publisher
    )
    finding_id = await service.discover_finding(command)
"""

from __future__ import annotations

from typing import Any

from app.application.common.result import Result, ResultFactory
from app.application.common.pagination import PaginationParams, PagedResult
from app.application.commands.finding import (
    DiscoverFindingCommand,
    AcknowledgeFindingCommand,
    ResolveFindingCommand,
    MarkFindingFalsePositiveCommand,
    AcceptFindingCommand,
    UpdateFindingCommand,
    DeleteFindingCommand,
)
from app.application.queries.finding import (
    GetFindingByIdQuery,
    ListFindingsQuery,
    SearchFindingsQuery,
    GetCriticalFindingsQuery,
    GetOpenFindingsQuery,
)
from app.domain.entities.finding import Finding, FindingId
from app.domain.value_objects.severity import Severity
from app.domain.value_objects.risk_score import RiskScore
from app.domain.repositories.finding_repository import FindingRepository
from app.domain.events.publisher import EventPublisher
from app.domain.services.risk_calculation import RiskCalculationService
from app.domain.services.severity_calculation import SeverityCalculationService


class FindingService:
    """Application service for finding operations.

    Responsibilities:
    - Coordinate repository access
    - Coordinate domain services
    - Publish events
    - Handle transactions
    """

    def __init__(
        self,
        finding_repo: FindingRepository,
        event_publisher: EventPublisher,
    ) -> None:
        """Initialize the service.

        Args:
            finding_repo: The finding repository port.
            event_publisher: The event publisher port.
        """
        self._finding_repo = finding_repo
        self._event_publisher = event_publisher
        self._risk_service = RiskCalculationService()
        self._severity_service = SeverityCalculationService()

    async def discover_finding(
        self, command: DiscoverFindingCommand
    ) -> Result[str]:
        """Discover a new finding.

        Args:
            command: The discover finding command.

        Returns:
            Result with the finding ID.
        """
        try:
            # Calculate severity
            severity = Severity.medium()
            if command.cvss_score is not None:
                severity = self._severity_service.calculate_cvss_severity(command.cvss_score)
            else:
                # Convert string severity to Severity object
                severity_map = {
                    "none": Severity.none(),
                    "info": Severity.info(),
                    "low": Severity.low(),
                    "medium": Severity.medium(),
                    "high": Severity.high(),
                    "critical": Severity.critical(),
                }
                severity = severity_map.get(command.severity.lower(), Severity.medium())

            # Create domain entity
            from app.domain.common.identifier import Identifier
            asset_id = Identifier.from_value(command.asset_id) if command.asset_id else None
            assessment_id = Identifier.from_value(command.assessment_id) if command.assessment_id else None

            finding = Finding.create(
                title=command.title,
                description=command.description,
                severity=severity,
                asset_id=asset_id,
                assessment_id=assessment_id,
            )

            # Calculate risk score
            finding.risk_score = self._risk_service.calculate_finding_risk(severity)

            # Add references
            finding.references = command.references

            # Save to repository
            await self._finding_repo.save(finding)

            return ResultFactory.ok(str(finding.id))

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def acknowledge_finding(
        self, command: AcknowledgeFindingCommand
    ) -> Result[None]:
        """Acknowledge a finding.

        Args:
            command: The acknowledge finding command.

        Returns:
            Result indicating success or failure.
        """
        try:
            finding_id = FindingId.from_value(command.finding_id)
            finding = await self._finding_repo.find_by_id(finding_id)

            if finding is None:
                return ResultFactory.fail(f"Finding not found: {command.finding_id}")

            finding.acknowledge()
            await self._finding_repo.save(finding)

            events = finding.clear_events()
            for event in events:
                await self._event_publisher.publish(event)

            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def resolve_finding(
        self, command: ResolveFindingCommand
    ) -> Result[None]:
        """Resolve a finding.

        Args:
            command: The resolve finding command.

        Returns:
            Result indicating success or failure.
        """
        try:
            finding_id = FindingId.from_value(command.finding_id)
            finding = await self._finding_repo.find_by_id(finding_id)

            if finding is None:
                return ResultFactory.fail(f"Finding not found: {command.finding_id}")

            finding.resolve()
            await self._finding_repo.save(finding)

            events = finding.clear_events()
            for event in events:
                await self._event_publisher.publish(event)

            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def mark_false_positive(
        self, command: MarkFindingFalsePositiveCommand
    ) -> Result[None]:
        """Mark a finding as false positive.

        Args:
            command: The mark false positive command.

        Returns:
            Result indicating success or failure.
        """
        try:
            finding_id = FindingId.from_value(command.finding_id)
            finding = await self._finding_repo.find_by_id(finding_id)

            if finding is None:
                return ResultFactory.fail(f"Finding not found: {command.finding_id}")

            finding.mark_false_positive()
            await self._finding_repo.save(finding)

            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def accept_finding(
        self, command: AcceptFindingCommand
    ) -> Result[None]:
        """Accept a finding risk.

        Args:
            command: The accept finding command.

        Returns:
            Result indicating success or failure.
        """
        try:
            finding_id = FindingId.from_value(command.finding_id)
            finding = await self._finding_repo.find_by_id(finding_id)

            if finding is None:
                return ResultFactory.fail(f"Finding not found: {command.finding_id}")

            finding.accept()
            await self._finding_repo.save(finding)

            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def delete_finding(
        self, command: DeleteFindingCommand
    ) -> Result[None]:
        """Delete a finding.

        Args:
            command: The delete finding command.

        Returns:
            Result indicating success or failure.
        """
        try:
            finding_id = FindingId.from_value(command.finding_id)
            await self._finding_repo.delete(finding_id)
            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def get_finding(
        self, query: GetFindingByIdQuery
    ) -> Result[dict | None]:
        """Get a finding by ID.

        Args:
            query: The get finding query.

        Returns:
            Result with the finding data.
        """
        try:
            finding_id = FindingId.from_value(query.finding_id)
            finding = await self._finding_repo.find_by_id(finding_id)

            if finding is None:
                return ResultFactory.ok(None)

            data = {
                "id": str(finding.id),
                "title": finding.title,
                "description": finding.description,
                "severity": finding.severity.label,
                "risk_score": finding.risk_score.value,
                "status": finding.status.value,
                "asset_id": str(finding.asset_id) if finding.asset_id else None,
                "assessment_id": str(finding.assessment_id) if finding.assessment_id else None,
                "recommendation": finding.recommendation,
                "references": finding.references,
                "discovered_at": finding.discovered_at.isoformat(),
                "resolved_at": finding.resolved_at.isoformat() if finding.resolved_at else None,
                "created_at": finding.created_at.isoformat(),
            }

            return ResultFactory.ok(data)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def list_findings(
        self, query: ListFindingsQuery
    ) -> Result[PagedResult[dict]]:
        """List findings with pagination.

        Args:
            query: The list findings query.

        Returns:
            Result with paginated findings.
        """
        try:
            findings = []
            async for finding in self._finding_repo.find_all():
                findings.append({
                    "id": str(finding.id),
                    "title": finding.title,
                    "severity": finding.severity.label,
                    "risk_score": finding.risk_score.value,
                    "status": finding.status.value,
                    "discovered_at": finding.discovered_at.isoformat(),
                })

            start = query.pagination.offset
            end = start + query.pagination.page_size
            paginated = findings[start:end]

            result = PagedResult(
                items=paginated,
                total=len(findings),
                params=query.pagination,
            )

            return ResultFactory.ok(result)

        except Exception as e:
            return ResultFactory.fail(str(e))
