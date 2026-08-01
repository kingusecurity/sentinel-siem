"""Assessment Commands for Sentinel SIEM.

Commands for assessment operations.
No infrastructure dependencies.

Example:
    command = CreateAssessmentCommand(
        name="Q4 Security Audit",
        description="Quarterly security assessment",
        asset_ids=["asset-1", "asset-2"]
    )
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.application.common.command import Command


@dataclass(frozen=True)
class CreateAssessmentCommand(Command[str]):
    """Command to create a new assessment."""

    name: str = ""
    description: str = ""
    asset_ids: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class StartAssessmentCommand(Command[None]):
    """Command to start an assessment."""

    assessment_id: str = ""


@dataclass(frozen=True)
class CompleteAssessmentCommand(Command[None]):
    """Command to complete an assessment."""

    assessment_id: str = ""


@dataclass(frozen=True)
class CancelAssessmentCommand(Command[None]):
    """Command to cancel an assessment."""

    assessment_id: str = ""
    reason: str = ""


@dataclass(frozen=True)
class AddAssetToAssessmentCommand(Command[None]):
    """Command to add an asset to an assessment."""

    assessment_id: str = ""
    asset_id: str = ""


@dataclass(frozen=True)
class RemoveAssetFromAssessmentCommand(Command[None]):
    """Command to remove an asset from an assessment."""

    assessment_id: str = ""
    asset_id: str = ""


@dataclass(frozen=True)
class DeleteAssessmentCommand(Command[None]):
    """Command to delete an assessment."""

    assessment_id: str = ""


@dataclass(frozen=True)
class UpdateAssessmentCommand(Command[None]):
    """Command to update assessment details."""

    assessment_id: str = ""
    name: str | None = None
    description: str | None = None
