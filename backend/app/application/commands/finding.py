"""Finding Commands for Sentinel SIEM.

Commands for finding operations.
No infrastructure dependencies.

Example:
    command = DiscoverFindingCommand(
        title="SQL Injection vulnerability",
        severity="high",
        assessment_id="assessment-1"
    )
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.application.common.command import Command


@dataclass(frozen=True)
class DiscoverFindingCommand(Command[str]):
    """Command to discover a new finding."""

    title: str = ""
    description: str = ""
    severity: str = "medium"
    cvss_score: float | None = None
    asset_id: str | None = None
    assessment_id: str | None = None
    recommendation: str = ""
    references: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class AcknowledgeFindingCommand(Command[None]):
    """Command to acknowledge a finding."""

    finding_id: str = ""


@dataclass(frozen=True)
class ResolveFindingCommand(Command[None]):
    """Command to resolve a finding."""

    finding_id: str = ""
    resolution_notes: str = ""


@dataclass(frozen=True)
class MarkFindingFalsePositiveCommand(Command[None]):
    """Command to mark a finding as false positive."""

    finding_id: str = ""
    reason: str = ""


@dataclass(frozen=True)
class AcceptFindingCommand(Command[None]):
    """Command to accept a finding risk."""

    finding_id: str = ""
    acceptance_reason: str = ""


@dataclass(frozen=True)
class UpdateFindingCommand(Command[None]):
    """Command to update finding details."""

    finding_id: str = ""
    title: str | None = None
    description: str | None = None
    severity: str | None = None
    recommendation: str | None = None


@dataclass(frozen=True)
class DeleteFindingCommand(Command[None]):
    """Command to delete a finding."""

    finding_id: str = ""


@dataclass(frozen=True)
class BulkResolveFindingsCommand(Command[int]):
    """Command to bulk resolve findings."""

    finding_ids: list[str] = field(default_factory=list)
    resolution_notes: str = ""
