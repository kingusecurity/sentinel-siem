"""Storage Ports for Sentinel SIEM.

Interfaces for file and blob storage.
No infrastructure dependencies.

Example:
    class FileStoragePort(ABC):
        @abstractmethod
        async def upload(self, path: str, data: bytes) -> str: ...
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any
from dataclasses import dataclass


@dataclass(frozen=True)
class FileMetadata:
    """File metadata."""

    path: str
    size: int
    content_type: str
    checksum: str


class FileStoragePort(ABC):
    """Port for file storage operations."""

    @abstractmethod
    async def upload(self, path: str, data: bytes, content_type: str = "") -> FileMetadata:
        """Upload a file.

        Args:
            path: The file path.
            data: The file data.
            content_type: Optional content type.

        Returns:
            File metadata.
        """
        ...

    @abstractmethod
    async def download(self, path: str) -> bytes:
        """Download a file.

        Args:
            path: The file path.

        Returns:
            The file data.
        """
        ...

    @abstractmethod
    async def delete(self, path: str) -> None:
        """Delete a file.

        Args:
            path: The file path.
        """
        ...

    @abstractmethod
    async def exists(self, path: str) -> bool:
        """Check if a file exists.

        Args:
            path: The file path.

        Returns:
            True if the file exists.
        """
        ...

    @abstractmethod
    async def get_metadata(self, path: str) -> FileMetadata:
        """Get file metadata.

        Args:
            path: The file path.

        Returns:
            File metadata.
        """
        ...

    @abstractmethod
    async def list_files(self, prefix: str = "") -> list[FileMetadata]:
        """List files with optional prefix.

        Args:
            prefix: Optional path prefix filter.

        Returns:
            List of file metadata.
        """
        ...


class BlobStoragePort(ABC):
    """Port for blob storage operations."""

    @abstractmethod
    async def put_blob(self, container: str, name: str, data: bytes) -> None:
        """Put a blob.

        Args:
            container: The container name.
            name: The blob name.
            data: The blob data.
        """
        ...

    @abstractmethod
    async def get_blob(self, container: str, name: str) -> bytes:
        """Get a blob.

        Args:
            container: The container name.
            name: The blob name.

        Returns:
            The blob data.
        """
        ...

    @abstractmethod
    async def delete_blob(self, container: str, name: str) -> None:
        """Delete a blob.

        Args:
            container: The container name.
            name: The blob name.
        """
        ...
