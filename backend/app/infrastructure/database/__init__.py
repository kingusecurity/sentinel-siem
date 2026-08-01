"""Database infrastructure for Sentinel SIEM.

Async SQLAlchemy database setup with connection pooling.
"""

from app.infrastructure.database.base import Database, DatabaseSettings
from app.infrastructure.database.engine import DatabaseEngine, DatabaseConfig
from app.infrastructure.database.session import SessionManager
from app.infrastructure.database.health import DatabaseHealthCheck, DatabaseHealth
from app.infrastructure.database.mixins import (
    Base,
    BaseModel,
    TimestampMixin,
    SoftDeleteMixin,
    VersionMixin,
    UUIDPrimaryKeyMixin,
    AuditMixin,
)
from app.infrastructure.database.metadata import metadata, get_metadata

__all__ = [
    "Database",
    "DatabaseSettings",
    "DatabaseEngine",
    "DatabaseConfig",
    "SessionManager",
    "DatabaseHealthCheck",
    "DatabaseHealth",
    "Base",
    "BaseModel",
    "TimestampMixin",
    "SoftDeleteMixin",
    "VersionMixin",
    "UUIDPrimaryKeyMixin",
    "AuditMixin",
    "metadata",
    "get_metadata",
]
