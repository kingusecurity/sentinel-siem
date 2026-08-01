"""ReportRepository port for Sentinel SIEM.

Repository interface for report persistence.
No infrastructure dependencies - this is a port only.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import AsyncIterator

from app.domain.entities.report import Report, ReportId
from app.domain.value_objects.report_type import ReportType


class ReportRepository(ABC):
    """Repository interface for reports.

    This is a port - the infrastructure layer provides
    the actual implementation.
    """

    @abstractmethod
    async def find_by_id(self, report_id: ReportId) -> Report | None:
        """Find a report by ID."""
        ...

    @abstractmethod
    async def save(self, report: Report) -> None:
        """Save a report."""
        ...

    @abstractmethod
    async def delete(self, report_id: ReportId) -> None:
        """Delete a report."""
        ...

    @abstractmethod
    async def find_all(self) -> AsyncIterator[Report]:
        """Find all reports."""
        ...

    @abstractmethod
    async def find_by_type(self, report_type: ReportType) -> AsyncIterator[Report]:
        """Find reports by type."""
        ...

    @abstractmethod
    async def find_by_status(self, status: str) -> AsyncIterator[Report]:
        """Find reports by status."""
        ...

    @abstractmethod
    async def find_pending_approval(self) -> AsyncIterator[Report]:
        """Find reports pending approval."""
        ...

    @abstractmethod
    async def count(self) -> int:
        """Count total reports."""
        ...

    @abstractmethod
    async def exists_by_id(self, report_id: ReportId) -> bool:
        """Check if a report exists."""
        ...
