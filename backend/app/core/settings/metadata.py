"""Application metadata for Sentinel SIEM.

This module provides a typed, immutable representation of application
metadata. It is used for health checks, API responses, logging context,
and observability instrumentation.

The metadata is loaded once at import time and remains constant for
the lifetime of the process.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Final

from app.core.settings.constants import (
    APP_DESCRIPTION,
    APP_LICENSE,
    APP_NAME,
    APP_REPOSITORY,
    APP_VENDOR,
    APP_VERSION,
)


@dataclass(frozen=True)
class AppMetadata:
    """Immutable application metadata.

    All fields are set at import time from constants and environment
    variables. The dataclass is frozen to prevent runtime mutation.
    """

    name: str = field(default=APP_NAME)
    version: str = field(default=APP_VERSION)
    description: str = field(default=APP_DESCRIPTION)
    vendor: str = field(default=APP_VENDOR)
    license: str = field(default=APP_LICENSE)
    repository: str = field(default=APP_REPOSITORY)

    # API version — independent of app version
    api_version: str = "v1"

    # Build metadata — populated from environment at container build time
    build_version: str = field(
        default_factory=lambda: os.getenv("BUILD_VERSION", APP_VERSION)
    )
    build_date: str = field(
        default_factory=lambda: os.getenv(
            "BUILD_DATE", datetime.now(timezone.utc).isoformat()
        )
    )
    commit_sha: str = field(
        default_factory=lambda: os.getenv("GIT_COMMIT_SHA", "unknown")
    )

    # Runtime context
    environment: str = field(
        default_factory=lambda: os.getenv("SENTINEL_ENV", "development")
    )

    @property
    def short_version(self) -> str:
        """Return the major.minor version string."""
        parts = self.version.split(".")
        return ".".join(parts[:2]) if len(parts) >= 2 else self.version

    @property
    def is_production(self) -> bool:
        """Check if running in production environment."""
        return self.environment == "production"

    def to_dict(self) -> dict[str, str]:
        """Serialize metadata to a dictionary for API responses."""
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "vendor": self.vendor,
            "license": self.license,
            "repository": self.repository,
            "api_version": self.api_version,
            "build_version": self.build_version,
            "build_date": self.build_date,
            "commit_sha": self.commit_sha,
            "environment": self.environment,
        }


# Module-level singleton — immutable and thread-safe
metadata: Final[AppMetadata] = AppMetadata()
