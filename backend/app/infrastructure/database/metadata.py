"""Database metadata for Sentinel SIEM.

Centralized metadata management for all ORM models.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import MetaData

from app.infrastructure.database.naming import NAMING_CONVENTION


def create_metadata() -> MetaData:
    """Create database metadata with naming conventions.

    Returns:
        Configured metadata instance.
    """
    return MetaData(naming_convention=NAMING_CONVENTION)


# Global metadata instance
metadata = create_metadata()


def get_metadata() -> MetaData:
    """Get the global metadata instance.

    Returns:
        The metadata instance.
    """
    return metadata
