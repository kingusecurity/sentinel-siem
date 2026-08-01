"""Report Commands for Sentinel SIEM.

Commands for report operations.
No infrastructure dependencies.

Example:
    command = GenerateReportCommand(
        title="Q4 Security Report",
        report_type="compliance",
        assessment_id="assessment-1"
    )
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.application.common.command import Command


@dataclass(frozen=True)
class CreateReportCommand(Command[str]):
    """Command to create a new report."""

    title: str = ""
    report_type: str = "summary"
    assessment_id: str | None = None


@dataclass(frozen=True)
class GenerateReportCommand(Command[None]):
    """Command to generate report content."""

    report_id: str = ""


@dataclass(frozen=True)
class ApproveReportCommand(Command[None]):
    """Command to approve a report."""

    report_id: str = ""
    approver_id: str = ""


@dataclass(frozen=True)
class DistributeReportCommand(Command[None]):
    """Command to distribute a report."""

    report_id: str = ""
    recipients: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class DeleteReportCommand(Command[None]):
    """Command to delete a report."""

    report_id: str = ""


@dataclass(frozen=True)
class UpdateReportCommand(Command[None]):
    """Command to update report details."""

    report_id: str = ""
    title: str | None = None
    report_type: str | None = None


@dataclass(frozen=True)
class PublishReportCommand(Command[None]):
    """Command to publish a report."""

    report_id: str = ""
    publication_channels: list[str] = field(default_factory=list)
