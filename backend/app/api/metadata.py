"""API Metadata for Sentinel SIEM.

Application metadata and versioning endpoints.
"""

from __future__ import annotations

import time
from typing import Any

from pydantic import BaseModel, Field

from app.api.constants import API_VERSION, API_TITLE


class ApplicationMetadata(BaseModel):
    """Application metadata response."""

    name: str = Field(
        default=API_TITLE,
        description="Application name",
    )
    version: str = Field(
        default=API_VERSION,
        description="API version",
    )
    environment: str = Field(
        description="Deployment environment",
    )
    uptime: float = Field(
        description="Application uptime in seconds",
    )
    build_info: dict[str, Any] | None = Field(
        default=None,
        description="Build information",
    )


class VersionInfo(BaseModel):
    """Version information response."""

    api_version: str = Field(
        default=API_VERSION,
        description="API version",
    )
    min_client_version: str | None = Field(
        default=None,
        description="Minimum supported client version",
    )
    deprecated_versions: list[str] = Field(
        default_factory=list,
        description="Deprecated API versions",
    )


class BuildInfo(BaseModel):
    """Build information."""

    commit_hash: str | None = Field(
        default=None,
        description="Git commit hash",
    )
    commit_date: str | None = Field(
        default=None,
        description="Git commit date",
    )
    branch: str | None = Field(
        default=None,
        description="Git branch",
    )
    python_version: str | None = Field(
        default=None,
        description="Python version",
    )


def create_metadata(
    startup_time: float,
    environment: str = "development",
) -> ApplicationMetadata:
    """Create application metadata.

    Args:
        startup_time: Application startup timestamp.
        environment: Deployment environment.

    Returns:
        Application metadata.
    """
    return ApplicationMetadata(
        environment=environment,
        uptime=time.time() - startup_time,
    )


def create_version_info() -> VersionInfo:
    """Create version information.

    Returns:
        Version information.
    """
    return VersionInfo(
        api_version=API_VERSION,
        deprecated_versions=[],
    )
