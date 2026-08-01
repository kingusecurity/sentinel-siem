"""Asset Validators for Sentinel SIEM.

Validators for asset commands.
No infrastructure dependencies.
"""

from __future__ import annotations

from typing import Any

from app.application.validators.assessment import IValidator, ValidationResult
from app.application.commands.asset import (
    RegisterAssetCommand,
    UpdateAssetCommand,
    DeleteAssetCommand,
)


class RegisterAssetValidator(IValidator[RegisterAssetCommand]):
    """Validator for RegisterAssetCommand."""

    def validate(self, command: RegisterAssetCommand) -> list[str]:
        """Validate the command."""
        errors = []

        if not command.hostname and not command.ip_address:
            errors.append("Either hostname or IP address is required")

        if command.hostname and len(command.hostname) > 253:
            errors.append("Hostname exceeds maximum length")

        if command.ip_address and len(command.ip_address) > 45:
            errors.append("IP address exceeds maximum length")

        return errors


class UpdateAssetValidator(IValidator[UpdateAssetCommand]):
    """Validator for UpdateAssetCommand."""

    def validate(self, command: UpdateAssetCommand) -> list[str]:
        """Validate the command."""
        errors = []

        if not command.asset_id:
            errors.append("Asset ID is required")

        if command.hostname and len(command.hostname) > 253:
            errors.append("Hostname exceeds maximum length")

        return errors


class DeleteAssetValidator(IValidator[DeleteAssetCommand]):
    """Validator for DeleteAssetCommand."""

    def validate(self, command: DeleteAssetCommand) -> list[str]:
        """Validate the command."""
        errors = []

        if not command.asset_id:
            errors.append("Asset ID is required")

        return errors
