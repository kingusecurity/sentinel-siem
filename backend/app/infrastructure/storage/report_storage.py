"""Report Storage for Sentinel SIEM.

Manages generated report files.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional
from dataclasses import dataclass

from app.infrastructure.storage.local_storage import LocalStorage


@dataclass
class StoredReport:
    """Stored report metadata."""

    report_id: str
    filename: str
    path: str
    size: int
    checksum: str
    format: str
    created_at: datetime


class ReportStorage:
    """Storage for managing generated reports.

    Example:
        report_store = ReportStorage(storage)
        stored = await report_store.save_report(
            report_id="r-123",
            filename="assessment_report.pdf",
            data=pdf_bytes,
            format="pdf",
        )
    """

    def __init__(self, storage: LocalStorage) -> None:
        """Initialize the report storage.

        Args:
            storage: The local storage instance.
        """
        self._storage = storage
        self._prefix = "reports"

    async def save_report(
        self,
        report_id: str,
        filename: str,
        data: bytes,
        format: str = "pdf",
    ) -> StoredReport:
        """Save a generated report.

        Args:
            report_id: The report ID.
            filename: The filename.
            data: The report data.
            format: The report format (pdf, csv, json).

        Returns:
            Stored report metadata.
        """
        path = f"{self._prefix}/{report_id}/{filename}"
        metadata = await self._storage.upload(path, data)

        return StoredReport(
            report_id=report_id,
            filename=filename,
            path=metadata.path,
            size=metadata.size,
            checksum=metadata.checksum,
            format=format,
            created_at=datetime.now(),
        )

    async def get_report(
        self,
        report_id: str,
        filename: str,
    ) -> bytes:
        """Get a report file.

        Args:
            report_id: The report ID.
            filename: The filename.

        Returns:
            The report data.
        """
        path = f"{self._prefix}/{report_id}/{filename}"
        return await self._storage.download(path)

    async def delete_report(
        self,
        report_id: str,
    ) -> None:
        """Delete all files for a report.

        Args:
            report_id: The report ID.
        """
        prefix = f"{self._prefix}/{report_id}"
        files = await self._storage.list_files(prefix)

        for file in files:
            await self._storage.delete(file.path)

    async def list_reports(
        self,
        report_id: str,
    ) -> list[StoredReport]:
        """List files for a report.

        Args:
            report_id: The report ID.

        Returns:
            List of stored report metadata.
        """
        prefix = f"{self._prefix}/{report_id}"
        files = await self._storage.list_files(prefix)

        return [
            StoredReport(
                report_id=report_id,
                filename=f.path.split("/")[-1],
                path=f.path,
                size=f.size,
                checksum=f.checksum,
                format=f.path.split(".")[-1],
                created_at=datetime.now(),
            )
            for f in files
        ]
