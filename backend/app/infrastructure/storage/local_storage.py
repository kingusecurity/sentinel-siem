"""Local Storage for Sentinel SIEM.

Local filesystem storage implementation.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any
from dataclasses import dataclass

from app.application.ports.storage import FileStoragePort, FileMetadata


@dataclass
class LocalStorageConfig:
    """Local storage configuration."""

    base_path: str = "./storage"
    temp_path: str = "./storage/temp"
    max_file_size_mb: int = 100


class LocalStorage(FileStoragePort):
    """Local filesystem storage implementation.

    Example:
        storage = LocalStorage(config)
        metadata = await storage.upload("reports/report.pdf", data)
    """

    def __init__(self, config: LocalStorageConfig) -> None:
        """Initialize the storage.

        Args:
            config: Storage configuration.
        """
        self._config = config
        self._base_path = Path(config.base_path)
        self._temp_path = Path(config.temp_path)

    async def initialize(self) -> None:
        """Initialize storage directories."""
        self._base_path.mkdir(parents=True, exist_ok=True)
        self._temp_path.mkdir(parents=True, exist_ok=True)

    async def upload(
        self,
        path: str,
        data: bytes,
        content_type: str = "",
    ) -> FileMetadata:
        """Upload a file.

        Args:
            path: The file path.
            data: The file data.
            content_type: Optional content type.

        Returns:
            File metadata.
        """
        # Sanitize path to prevent traversal
        safe_path = self._sanitize_path(path)
        file_path = self._base_path / safe_path

        # Create parent directories
        file_path.parent.mkdir(parents=True, exist_ok=True)

        # Write file
        file_path.write_bytes(data)

        # Calculate checksum
        checksum = hashlib.sha256(data).hexdigest()

        return FileMetadata(
            path=str(safe_path),
            size=len(data),
            content_type=content_type,
            checksum=checksum,
        )

    async def download(self, path: str) -> bytes:
        """Download a file.

        Args:
            path: The file path.

        Returns:
            The file data.
        """
        safe_path = self._sanitize_path(path)
        file_path = self._base_path / safe_path

        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {path}")

        return file_path.read_bytes()

    async def delete(self, path: str) -> None:
        """Delete a file.

        Args:
            path: The file path.
        """
        safe_path = self._sanitize_path(path)
        file_path = self._base_path / safe_path

        if file_path.exists():
            file_path.unlink()

    async def exists(self, path: str) -> bool:
        """Check if a file exists.

        Args:
            path: The file path.

        Returns:
            True if the file exists.
        """
        safe_path = self._sanitize_path(path)
        file_path = self._base_path / safe_path
        return file_path.exists()

    async def get_metadata(self, path: str) -> FileMetadata:
        """Get file metadata.

        Args:
            path: The file path.

        Returns:
            File metadata.
        """
        safe_path = self._sanitize_path(path)
        file_path = self._base_path / safe_path

        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {path}")

        stat = file_path.stat()

        # Calculate checksum
        data = file_path.read_bytes()
        checksum = hashlib.sha256(data).hexdigest()

        return FileMetadata(
            path=str(safe_path),
            size=stat.st_size,
            content_type="",
            checksum=checksum,
        )

    async def list_files(self, prefix: str = "") -> list[FileMetadata]:
        """List files with optional prefix.

        Args:
            prefix: Optional path prefix filter.

        Returns:
            List of file metadata.
        """
        results = []
        search_path = self._base_path / prefix if prefix else self._base_path

        if not search_path.exists():
            return results

        for file_path in search_path.rglob("*"):
            if file_path.is_file():
                relative_path = file_path.relative_to(self._base_path)
                stat = file_path.stat()

                results.append(FileMetadata(
                    path=str(relative_path),
                    size=stat.st_size,
                    content_type="",
                    checksum="",
                ))

        return results

    def _sanitize_path(self, path: str) -> Path:
        """Sanitize path to prevent traversal attacks."""
        # Remove leading slashes and normalize
        path = path.lstrip("/").lstrip("\\")
        path = os.path.normpath(path)

        # Check for traversal
        if ".." in path:
            raise ValueError(f"Invalid path: {path}")

        return Path(path)
