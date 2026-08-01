"""File Manager for Sentinel SIEM.

High-level file management operations.
"""

from __future__ import annotations

from pathlib import Path
from typing import BinaryIO

from app.infrastructure.storage.local_storage import LocalStorage


class FileManager:
    """High-level file manager for organizing and managing files.

    Example:
        manager = FileManager(storage)
        await manager.save_assessment_file(assessment_id, "scan.nessus", data)
    """

    def __init__(self, storage: LocalStorage) -> None:
        """Initialize the file manager.

        Args:
            storage: The local storage instance.
        """
        self._storage = storage

    async def save_assessment_file(
        self,
        assessment_id: str,
        filename: str,
        data: bytes,
    ) -> str:
        """Save a file for an assessment.

        Args:
            assessment_id: The assessment ID.
            filename: The filename.
            data: The file data.

        Returns:
            The saved file path.
        """
        path = f"assessments/{assessment_id}/{filename}"
        await self._storage.upload(path, data)
        return path

    async def get_assessment_file(
        self,
        assessment_id: str,
        filename: str,
    ) -> bytes:
        """Get a file for an assessment.

        Args:
            assessment_id: The assessment ID.
            filename: The filename.

        Returns:
            The file data.
        """
        path = f"assessments/{assessment_id}/{filename}"
        return await self._storage.download(path)

    async def list_assessment_files(
        self,
        assessment_id: str,
    ) -> list[dict]:
        """List files for an assessment.

        Args:
            assessment_id: The assessment ID.

        Returns:
            List of file info dicts.
        """
        prefix = f"assessments/{assessment_id}"
        files = await self._storage.list_files(prefix)
        return [
            {
                "path": f.path,
                "size": f.size,
            }
            for f in files
        ]

    async def save_report(
        self,
        report_id: str,
        filename: str,
        data: bytes,
    ) -> str:
        """Save a report file.

        Args:
            report_id: The report ID.
            filename: The filename.
            data: The file data.

        Returns:
            The saved file path.
        """
        path = f"reports/{report_id}/{filename}"
        await self._storage.upload(path, data)
        return path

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
            The file data.
        """
        path = f"reports/{report_id}/{filename}"
        return await self._storage.download(path)

    async def save_evidence(
        self,
        finding_id: str,
        filename: str,
        data: bytes,
    ) -> str:
        """Save an evidence file for a finding.

        Args:
            finding_id: The finding ID.
            filename: The filename.
            data: The file data.

        Returns:
            The saved file path.
        """
        path = f"evidence/{finding_id}/{filename}"
        await self._storage.upload(path, data)
        return path

    async def get_evidence(
        self,
        finding_id: str,
        filename: str,
    ) -> bytes:
        """Get an evidence file for a finding.

        Args:
            finding_id: The finding ID.
            filename: The filename.

        Returns:
            The file data.
        """
        path = f"evidence/{finding_id}/{filename}"
        return await self._storage.download(path)
