"""Mapper for Sentinel SIEM.

Maps between domain models and DTOs.
"""

from __future__ import annotations

from typing import Any

from app.assessment.models.assessment import Assessment
from app.assessment.models.target import AssessmentTarget
from app.assessment.models.profile import AssessmentProfile
from app.assessment.models.execution import AssessmentExecution
from app.assessment.models.progress import AssessmentProgress
from app.assessment.models.summary import AssessmentSummary
from app.assessment.models.schedule import AssessmentSchedule
from app.assessment.api.dto import (
    AssessmentResponseDTO,
    TargetResponseDTO,
    ProfileResponseDTO,
    ExecutionResponseDTO,
    ProgressResponseDTO,
    SummaryResponseDTO,
    ScheduleResponseDTO,
)


class AssessmentMapper:
    """Assessment mapper.

    Maps between domain models and DTOs.

    Example:
        mapper = AssessmentMapper()
        dto = mapper.to_assessment_response(assessment)
    """

    @staticmethod
    def to_assessment_response(assessment: Assessment) -> AssessmentResponseDTO:
        """Map assessment to response DTO.

        Args:
            assessment: Assessment model.

        Returns:
            Response DTO.
        """
        return AssessmentResponseDTO(
            id=assessment.id,
            name=assessment.name,
            description=assessment.description,
            assessment_type=assessment.assessment_type,
            state=assessment.state,
            priority=assessment.priority,
            organization_id=assessment.organization_id,
            profile_id=assessment.profile_id,
            created_by=assessment.created_by,
            scheduled_at=assessment.scheduled_at,
            started_at=assessment.started_at,
            completed_at=assessment.completed_at,
            cancelled_at=assessment.cancelled_at,
            failure_reason=assessment.failure_reason,
            metadata=assessment.metadata,
            tags=assessment.tags,
            config=assessment.config,
            error_count=assessment.error_count,
            retry_count=assessment.retry_count,
            duration=assessment.duration,
            valid_transitions=[s.value for s in assessment.get_valid_transitions()],
        )

    @staticmethod
    def to_target_response(target: AssessmentTarget) -> TargetResponseDTO:
        """Map target to response DTO.

        Args:
            target: Target model.

        Returns:
            Response DTO.
        """
        return TargetResponseDTO(
            id=target.id,
            assessment_id=target.assessment_id,
            name=target.name,
            target_type=target.target_type,
            address=target.address,
            port_range=target.port_range,
            status=target.status,
            metadata=target.metadata,
            config=target.config,
            validation_result=target.validation_result,
            error_message=target.error_message,
            priority=target.priority,
            group=target.group,
        )

    @staticmethod
    def to_profile_response(profile: AssessmentProfile) -> ProfileResponseDTO:
        """Map profile to response DTO.

        Args:
            profile: Profile model.

        Returns:
            Response DTO.
        """
        return ProfileResponseDTO(
            id=profile.id,
            name=profile.name,
            description=profile.description,
            profile_type=profile.profile_type,
            organization_id=profile.organization_id,
            is_system=profile.is_system,
            is_active=profile.is_active,
            scanners=profile.scanners or [],
            config=profile.config,
            tags=profile.tags,
            version=profile.version,
        )

    @staticmethod
    def to_execution_response(execution: AssessmentExecution) -> ExecutionResponseDTO:
        """Map execution to response DTO.

        Args:
            execution: Execution model.

        Returns:
            Response DTO.
        """
        return ExecutionResponseDTO(
            id=execution.id,
            assessment_id=execution.assessment_id,
            target_id=execution.target_id,
            scanner_type=execution.scanner_type,
            state=execution.state,
            phase=execution.phase,
            started_at=execution.started_at,
            completed_at=execution.completed_at,
            duration=execution.duration,
            progress=execution.progress,
            result=execution.result,
            error_message=execution.error_message,
            retry_count=execution.retry_count,
            max_retries=execution.max_retries,
            worker_id=execution.worker_id,
        )

    @staticmethod
    def to_progress_response(progress: AssessmentProgress) -> ProgressResponseDTO:
        """Map progress to response DTO.

        Args:
            progress: Progress model.

        Returns:
            Response DTO.
        """
        return ProgressResponseDTO(
            id=progress.id,
            assessment_id=progress.assessment_id,
            overall_progress=progress.overall_progress,
            total_targets=progress.total_targets,
            completed_targets=progress.completed_targets,
            failed_targets=progress.failed_targets,
            total_executions=progress.total_executions,
            completed_executions=progress.completed_executions,
            failed_executions=progress.failed_executions,
            scanner_progress=progress.scanner_progress or {},
            target_progress=progress.target_progress or {},
            started_at=progress.started_at,
            estimated_completion=progress.estimated_completion,
            actual_completion=progress.actual_completion,
            duration_seconds=progress.duration_seconds,
        )

    @staticmethod
    def to_summary_response(summary: AssessmentSummary) -> SummaryResponseDTO:
        """Map summary to response DTO.

        Args:
            summary: Summary model.

        Returns:
            Response DTO.
        """
        return SummaryResponseDTO(
            id=summary.id,
            assessment_id=summary.assessment_id,
            total_findings=summary.total_findings,
            critical_findings=summary.critical_findings,
            high_findings=summary.high_findings,
            medium_findings=summary.medium_findings,
            low_findings=summary.low_findings,
            informational_findings=summary.informational_findings,
            risk_score=summary.risk_score,
            risk_level=summary.risk_level,
            findings_by_type=summary.findings_by_type or {},
            findings_by_severity=summary.findings_by_severity or {},
            recommendations=summary.recommendations or [],
        )

    @staticmethod
    def to_schedule_response(schedule: AssessmentSchedule) -> ScheduleResponseDTO:
        """Map schedule to response DTO.

        Args:
            schedule: Schedule model.

        Returns:
            Response DTO.
        """
        return ScheduleResponseDTO(
            id=schedule.id,
            assessment_id=schedule.assessment_id,
            schedule_type=schedule.schedule_type,
            status=schedule.status,
            next_run_at=schedule.next_run_at,
            last_run_at=schedule.last_run_at,
            interval_seconds=schedule.interval_seconds,
            cron_expression=schedule.cron_expression,
            timezone=schedule.timezone,
            max_runs=schedule.max_runs,
            run_count=schedule.run_count,
        )

    @classmethod
    def to_assessment_list_response(
        cls,
        assessments: list[Assessment],
        total: int,
        page: int,
        page_size: int,
    ) -> dict[str, Any]:
        """Map assessment list to response.

        Args:
            assessments: List of assessments.
            total: Total count.
            page: Current page.
            page_size: Page size.

        Returns:
            List response dictionary.
        """
        return {
            "items": [cls.to_assessment_response(a) for a in assessments],
            "total": total,
            "page": page,
            "page_size": page_size,
        }
