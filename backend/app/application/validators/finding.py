"""Finding Validators for Sentinel SIEM.

Validators for finding commands.
No infrastructure dependencies.
"""

from __future__ import annotations

from typing import Any

from app.application.validators.assessment import IValidator, ValidationResult
from app.application.commands.finding import (
    DiscoverFindingCommand,
    AcknowledgeFindingCommand,
    ResolveFindingCommand,
    UpdateFindingCommand,
    DeleteFindingCommand,
)


class DiscoverFindingValidator(IValidator[DiscoverFindingCommand]):
    """Validator for DiscoverFindingCommand."""

    def validate(self, command: DiscoverFindingCommand) -> list[str]:
        """Validate the command."""
        errors = []

        if not command.title:
            errors.append("Title is required")

        if len(command.title) > 255:
            errors.append("Title exceeds maximum length")

        valid_severities = {"none", "info", "low", "medium", "high", "critical"}
        if command.severity.lower() not in valid_severities:
            errors.append(f"Invalid severity: {command.severity}")

        if command.cvss_score is not None:
            if not 0.0 <= command.cvss_score <= 10.0:
                errors.append("CVSS score must be between 0.0 and 10.0")

        return errors


class AcknowledgeFindingValidator(IValidator[AcknowledgeFindingCommand]):
    """Validator for AcknowledgeFindingCommand."""

    def validate(self, command: AcknowledgeFindingCommand) -> list[str]:
        """Validate the command."""
        errors = []

        if not command.finding_id:
            errors.append("Finding ID is required")

        return errors


class ResolveFindingValidator(IValidator[ResolveFindingCommand]):
    """Validator for ResolveFindingCommand."""

    def validate(self, command: ResolveFindingCommand) -> list[str]:
        """Validate the command."""
        errors = []

        if not command.finding_id:
            errors.append("Finding ID is required")

        return errors


class UpdateFindingValidator(IValidator[UpdateFindingCommand]):
    """Validator for UpdateFindingCommand."""

    def validate(self, command: UpdateFindingCommand) -> list[str]:
        """Validate the command."""
        errors = []

        if not command.finding_id:
            errors.append("Finding ID is required")

        if command.title and len(command.title) > 255:
            errors.append("Title exceeds maximum length")

        if command.severity:
            valid_severities = {"none", "info", "low", "medium", "high", "critical"}
            if command.severity.lower() not in valid_severities:
                errors.append(f"Invalid severity: {command.severity}")

        return errors


class DeleteFindingValidator(IValidator[DeleteFindingCommand]):
    """Validator for DeleteFindingCommand."""

    def validate(self, command: DeleteFindingCommand) -> list[str]:
        """Validate the command."""
        errors = []

        if not command.finding_id:
            errors.append("Finding ID is required")

        return errors
