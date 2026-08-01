"""Custom SQLAlchemy types for Sentinel SIEM.

Custom database types for enhanced functionality.
"""

from __future__ import annotations

import json
from typing import Any, Type

from sqlalchemy import TypeDecorator, String
from sqlalchemy.dialects.postgresql import JSONB, JSON


class JSONType(TypeDecorator):
    """Custom JSON type that works across databases."""

    impl = String
    cache_ok = True

    def __init__(self, json_encoder: Any = None, json_decoder: Any = None) -> None:
        self.json_encoder = json_encoder
        self.json_decoder = json_decoder
        super().__init__()

    def process_bind_param(self, value: Any, dialect: Any) -> str | None:
        """Convert Python value to database value."""
        if value is not None:
            return json.dumps(value, default=str)
        return value

    def process_result_value(self, value: str | None, dialect: Any) -> Any:
        """Convert database value to Python value."""
        if value is not None:
            return json.loads(value)
        return value

    def copy(self) -> JSONType:
        """Create a copy of this type."""
        return self.__class__(
            json_encoder=self.json_encoder,
            json_decoder=self.json_decoder,
        )


class EncryptedString(TypeDecorator):
    """Placeholder for encrypted string storage.

    In production, this would use encryption at rest.
    """

    impl = String
    cache_ok = True

    def process_bind_param(self, value: str | None, dialect: Any) -> str | None:
        """Encrypt value before storing."""
        # Placeholder - implement encryption in production
        return value

    def process_result_value(self, value: str | None, dialect: Any) -> str | None:
        """Decrypt value after retrieval."""
        # Placeholder - implement decryption in production
        return value


class TrimmedString(TypeDecorator):
    """String type that automatically trims whitespace."""

    impl = String
    cache_ok = True

    def process_bind_param(self, value: str | None, dialect: Any) -> str | None:
        """Trim whitespace."""
        if value is not None:
            return value.strip()
        return value

    def process_result_value(self, value: str | None, dialect: Any) -> str | None:
        """Trim whitespace."""
        if value is not None:
            return value.strip()
        return value
