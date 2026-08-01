"""Evidence Storage for Sentinel SIEM.

Manages evidence files associated with findings.
"""

from __future__ import annotations

from typing import Optional
from dataclasses import dataclass, field

from app.infrastructure.storage.local_storage import LocalStorage


@dataclass
class EvidenceItem:
    """Evidence item metadata."""

    finding_id: str
    filename: str
    path: str
    size: int
    checksum: str
    content_type: str = ""
    description: str = ""


class EvidenceStorage:
    """Storage for managing evidence files.

    Example:
        evidence_store = EvidenceStorage(storage)
        item = await evidence_store.add_evidence(
            finding_id="f-123",
            filename="screenshot.png",
            data=image_bytes,
            description="Vulnerability screenshot",
        )
    """

    def __init__(self, storage: LocalStorage) -> None:
        """Initialize the evidence storage.

        Args:
            storage: The local storage instance.
        """
        self._storage = storage
        self._prefix = "evidence"

    async def add_evidence(
        self,
        finding_id: str,
        filename: str,
        data: bytes,
        content_type: str = "",
        description: str = "",
    ) -> EvidenceItem:
        """Add evidence for a finding.

        Args:
            finding_id: The finding ID.
            filename: The original filename.
            data: The file data.
            content_type: Optional content type.
            description: Optional description.

        Returns:
            Evidence item metadata.
        """
        path = f"{self._prefix}/{finding_id}/{filename}"
        metadata = await self._storage.upload(path, data, content_type)

        return EvidenceItem(
            finding_id=finding_id,
            filename=filename,
            path=metadata.path,
            size=metadata.size,
            checksum=metadata.checksum,
            content_type=content_type,
            description=description,
        )

    async def get_evidence(
        self,
        finding_id: str,
        filename: str,
    ) -> bytes:
        """Get evidence file data.

        Args:
            finding_id: The finding ID.
            filename: The filename.

        Returns:
            The file data.
        """
        path = f"{self._prefix}/{finding_id}/{filename}"
        return await self._storage.download(path)

    async def remove_evidence(
        self,
        finding_id: str,
        filename: str,
    ) -> None:
        """Remove evidence file.

        Args:
            finding_id: The finding ID.
            filename: The filename.
        """
        path = f"{self._prefix}/{finding_id}/{filename}"
        await self._storage.delete(path)

    async def list_evidence(
        self,
        finding_id: str,
    ) -> list[EvidenceItem]:
        """List evidence files for a finding.

        Args:
            finding_id: The finding ID.

        Returns:
            List of evidence items.
        """
        prefix = f"{self._prefix}/{finding_id}"
        files = await self._storage.list_files(prefix)

        return [
            EvidenceItem(
                finding_id=finding_id,
                filename=f.path.split("/")[-1],
                path=f.path,
                size=f.size,
                checksum=f.checksum,
            )
            for f in files
        ]
