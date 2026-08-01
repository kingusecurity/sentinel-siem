"""Report Validators for Sentinel SIEM.

Validators for report commands.
No infrastructure dependencies.
"""

from __future__ import annotations

from typing import Any

from app.application.validators.assessment import IValidator, ValidationResult
from app.application.commands.report import (
    CreateReportCommand,
    GenerateReportCommand,
    ApproveReportCommand,
    DistributeReportCommand,
    DeleteReportCommand,
)


class CreateReportValidator(IValidator[CreateReportCommand]):
    """Validator for CreateReportCommand."""

    def validate(self, command: CreateReportCommand) -> list[str]:
        """Validate the command."""
        errors = []

        if not command.title:
            errors.append("Title is required")

        if len(command.title) > 255:
            errors.append("Title exceeds maximum length")

        valid_types = {"compliance", "executive", "technical", "incident", "summary"}
        if command.report_type.lower() not in valid_types:
            errors.append(f"Invalid report type: {command.report_type}")

        return errors


class GenerateReportValidator(IValidator[GenerateReportCommand]):
    """Validator for GenerateReportCommand."""

    def validate(self, command: GenerateReportCommand) -> list[str]:
        """Validate the command."""
        errors = []

        if not command.report_id:
            errors.append("Report ID is required")

        return errors


class ApproveReportValidator(IValidator[ApproveReportCommand]):
    """Validator for ApproveReportCommand."""

    def validate(self, command: ApproveReportCommand) -> list[str]:
        """Validate the command."""
        errors = []

        if not command.report_id:
            errors.append("Report ID is required")

        if not command.approver_id:
            errors.append("Approver ID is required")

        return errors


class DistributeReportValidator(IValidator[DistributeReportCommand]):
    """Validator for DistributeReportCommand."""

    def validate(self, command: DistributeReportCommand) -> list[str]:
        """Validate the command."""
        errors = []

        if not command.report_id:
            errors.append("Report ID is required")

        if not command.recipients:
            errors.append("At least one recipient is required")

        return errors


class DeleteReportValidator(IValidator[DeleteReportCommand]):
    """Validator for DeleteReportCommand."""

    def validate(self, command: DeleteReportCommand) -> list[str]:
        """Validate the command."""
        errors = []

        if not command.report_id:
            errors.append("Report ID is required")

        return errors
