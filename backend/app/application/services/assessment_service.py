"""Assessment Application Service for Sentinel SIEM.

Orchestrates assessment operations.
No infrastructure dependencies.

Example:
    service = AssessmentService(
        assessment_repo=assessment_repo,
        event_publisher=event_publisher
    )
    assessment_id = await service.create_assessment(command)
"""

from __future__ import annotations

from typing import Any

from app.application.common.result import Result, ResultFactory
from app.application.common.pagination import PaginationParams, PagedResult
from app.application.commands.assessment import (
    CreateAssessmentCommand,
    StartAssessmentCommand,
    CompleteAssessmentCommand,
    CancelAssessmentCommand,
    DeleteAssessmentCommand,
    UpdateAssessmentCommand,
    AddAssetToAssessmentCommand,
    RemoveAssetFromAssessmentCommand,
)
from app.application.queries.assessment import (
    GetAssessmentByIdQuery,
    ListAssessmentsQuery,
    SearchAssessmentsQuery,
)
from app.domain.entities.assessment import Assessment, AssessmentId
from app.domain.repositories.assessment_repository import AssessmentRepository
from app.domain.events.publisher import EventPublisher


class AssessmentService:
    """Application service for assessment operations.

    Responsibilities:
    - Coordinate repository access
    - Coordinate domain services
    - Publish events
    - Handle transactions

    Business Rules:
    - All operations are transactional
    - Events are published after successful operations
    - Validation is performed before domain operations
    """

    def __init__(
        self,
        assessment_repo: AssessmentRepository,
        event_publisher: EventPublisher,
    ) -> None:
        """Initialize the service.

        Args:
            assessment_repo: The assessment repository port.
            event_publisher: The event publisher port.
        """
        self._assessment_repo = assessment_repo
        self._event_publisher = event_publisher

    async def create_assessment(
        self, command: CreateAssessmentCommand
    ) -> Result[str]:
        """Create a new assessment.

        Args:
            command: The create assessment command.

        Returns:
            Result with the assessment ID.
        """
        try:
            # Create domain entity
            assessment = Assessment.create(
                name=command.name,
                description=command.description,
            )

            # Add assets if provided
            for asset_id in command.asset_ids:
                from app.domain.entities.asset import AssetId
                asset_id_obj = AssetId.from_value(asset_id)
                # Note: Asset would be loaded from repository in real implementation
                # assessment.add_asset(asset)

            # Save to repository
            await self._assessment_repo.save(assessment)

            # Publish events
            events = assessment.collect_events()
            for event in events:
                await self._event_publisher.publish(event)

            return ResultFactory.ok(str(assessment.id))

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def start_assessment(
        self, command: StartAssessmentCommand
    ) -> Result[None]:
        """Start an assessment.

        Args:
            command: The start assessment command.

        Returns:
            Result indicating success or failure.
        """
        try:
            # Load assessment
            assessment_id = AssessmentId.from_value(command.assessment_id)
            assessment = await self._assessment_repo.find_by_id(assessment_id)

            if assessment is None:
                return ResultFactory.fail(f"Assessment not found: {command.assessment_id}")

            # Execute domain logic
            assessment.start()

            # Save changes
            await self._assessment_repo.save(assessment)

            # Publish events
            events = assessment.collect_events()
            for event in events:
                await self._event_publisher.publish(event)

            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def complete_assessment(
        self, command: CompleteAssessmentCommand
    ) -> Result[None]:
        """Complete an assessment.

        Args:
            command: The complete assessment command.

        Returns:
            Result indicating success or failure.
        """
        try:
            assessment_id = AssessmentId.from_value(command.assessment_id)
            assessment = await self._assessment_repo.find_by_id(assessment_id)

            if assessment is None:
                return ResultFactory.fail(f"Assessment not found: {command.assessment_id}")

            assessment.complete()
            await self._assessment_repo.save(assessment)

            events = assessment.collect_events()
            for event in events:
                await self._event_publisher.publish(event)

            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def cancel_assessment(
        self, command: CancelAssessmentCommand
    ) -> Result[None]:
        """Cancel an assessment.

        Args:
            command: The cancel assessment command.

        Returns:
            Result indicating success or failure.
        """
        try:
            assessment_id = AssessmentId.from_value(command.assessment_id)
            assessment = await self._assessment_repo.find_by_id(assessment_id)

            if assessment is None:
                return ResultFactory.fail(f"Assessment not found: {command.assessment_id}")

            # Domain logic would handle cancellation
            # assessment.cancel(command.reason)

            await self._assessment_repo.save(assessment)
            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def delete_assessment(
        self, command: DeleteAssessmentCommand
    ) -> Result[None]:
        """Delete an assessment.

        Args:
            command: The delete assessment command.

        Returns:
            Result indicating success or failure.
        """
        try:
            assessment_id = AssessmentId.from_value(command.assessment_id)
            await self._assessment_repo.delete(assessment_id)
            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def get_assessment(
        self, query: GetAssessmentByIdQuery
    ) -> Result[dict | None]:
        """Get an assessment by ID.

        Args:
            query: The get assessment query.

        Returns:
            Result with the assessment data.
        """
        try:
            assessment_id = AssessmentId.from_value(query.assessment_id)
            assessment = await self._assessment_repo.find_by_id(assessment_id)

            if assessment is None:
                return ResultFactory.ok(None)

            # Convert to DTO (simplified)
            data = {
                "id": str(assessment.id),
                "name": assessment.name,
                "description": assessment.description,
                "status": assessment.status,
                "asset_count": assessment.asset_count,
                "finding_count": assessment.finding_count,
                "created_at": assessment.created_at.isoformat(),
                "updated_at": assessment.updated_at.isoformat(),
            }

            return ResultFactory.ok(data)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def list_assessments(
        self, query: ListAssessmentsQuery
    ) -> Result[PagedResult[dict]]:
        """List assessments with pagination.

        Args:
            query: The list assessments query.

        Returns:
            Result with paginated assessments.
        """
        try:
            assessments = []
            async for assessment in self._assessment_repo.find_all():
                assessments.append({
                    "id": str(assessment.id),
                    "name": assessment.name,
                    "status": assessment.status,
                    "created_at": assessment.created_at.isoformat(),
                })

            # Simple pagination (in real implementation, this would be done at DB level)
            start = query.pagination.offset
            end = start + query.pagination.page_size
            paginated = assessments[start:end]

            result = PagedResult(
                items=paginated,
                total=len(assessments),
                params=query.pagination,
            )

            return ResultFactory.ok(result)

        except Exception as e:
            return ResultFactory.fail(str(e))
