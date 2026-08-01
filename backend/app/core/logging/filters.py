"""Log filters for Sentinel SIEM.

Provides configurable filters for controlling which log records
are emitted. Filters can be applied at the handler level or
as structlog processors.

Design principles:
- Filters are composable — multiple filters can be stacked
- Filters never raise exceptions — they return True/False
- Filters are stateless — no side effects between calls
- Custom filters can be registered at runtime

Usage:
    from app.core.logging.filters import (
        LevelFilter,
        ModuleFilter,
        SamplingFilter,
        compose_filters,
    )

    # Filter by level
    f = LevelFilter(min_level="WARNING")

    # Filter by module
    f = ModuleFilter(exclude=["uvicorn", "httpcore"])

    # Compose multiple filters
    f = compose_filters(
        LevelFilter(min_level="INFO"),
        ModuleFilter(exclude=["uvicorn"]),
    )
"""

from __future__ import annotations

import logging
import random
from abc import ABC, abstractmethod
from typing import Any

from app.core.logging.constants import ALWAYS_EMIT_LEVELS


class BaseFilter(ABC):
    """Abstract base class for log filters.

    All custom filters should inherit from this class and
    implement the `should_emit` method.
    """

    @abstractmethod
    def should_emit(self, record: dict[str, Any]) -> bool:
        """Determine if a log record should be emitted.

        Args:
            record: The log record as a dictionary.

        Returns:
            True if the record should be emitted, False otherwise.
        """

    def __call__(self, record: dict[str, Any]) -> bool:
        """Make the filter callable for use in handler filter lists."""
        return self.should_emit(record)


class LevelFilter(BaseFilter):
    """Filter log records by severity level.

    Records at or above the minimum level are emitted.
    AUDIT and SECURITY levels are always emitted (configurable).

    Attributes:
        min_level: Minimum numeric log level to emit.
        always_emit_custom: Whether to always emit AUDIT/SECURITY.
    """

    LEVEL_MAP: dict[str, int] = {
        "DEBUG": logging.DEBUG,
        "INFO": logging.INFO,
        "WARNING": logging.WARNING,
        "ERROR": logging.ERROR,
        "CRITICAL": logging.CRITICAL,
        "AUDIT": 25,
        "SECURITY": 35,
    }

    def __init__(
        self,
        min_level: str = "INFO",
        always_emit_custom: bool = True,
    ) -> None:
        """Initialize the level filter.

        Args:
            min_level: Minimum log level name.
            always_emit_custom: Always emit AUDIT/SECURITY levels.
        """
        self.min_level = self.LEVEL_MAP.get(
            min_level.upper(), logging.INFO
        )
        self.always_emit_custom = always_emit_custom

    def should_emit(self, record: dict[str, Any]) -> bool:
        """Check if the record meets the minimum level."""
        level = record.get("level", "INFO")
        level_num = self.LEVEL_MAP.get(level.upper(), logging.INFO)

        if self.always_emit_custom and level_num in ALWAYS_EMIT_LEVELS:
            return True

        return level_num >= self.min_level


class ModuleFilter(BaseFilter):
    """Filter log records by logger name / module.

    Supports both include and exclude modes:
    - include: Only emit records from listed modules
    - exclude: Emit records from all modules except listed ones

    Attributes:
        include: Modules to include (empty = include all).
        exclude: Modules to exclude (empty = exclude none).
    """

    def __init__(
        self,
        include: list[str] | None = None,
        exclude: list[str] | None = None,
    ) -> None:
        """Initialize the module filter.

        Args:
            include: If provided, only these modules are emitted.
            exclude: These modules are excluded from emission.
        """
        self.include = frozenset(include or [])
        self.exclude = frozenset(exclude or [])

    def should_emit(self, record: dict[str, Any]) -> bool:
        """Check if the record's module is allowed."""
        logger_name = record.get("logger", "")

        if self.include:
            return any(
                logger_name.startswith(mod) for mod in self.include
            )

        if self.exclude:
            return not any(
                logger_name.startswith(mod) for mod in self.exclude
            )

        return True


class SamplingFilter(BaseFilter):
    """Randomly sample a percentage of log records.

    Useful for high-volume DEBUG logs in production.

    Attributes:
        rate: Percentage of records to emit (0.0 to 1.0).
    """

    def __init__(self, rate: float = 1.0) -> None:
        """Initialize the sampling filter.

        Args:
            rate: Percentage of records to emit (0.0-1.0).
        """
        if not 0.0 <= rate <= 1.0:
            raise ValueError(
                f"Sampling rate must be between 0.0 and 1.0, got {rate}"
            )
        self.rate = rate

    def should_emit(self, record: dict[str, Any]) -> bool:
        """Randomly decide whether to emit this record."""
        if self.rate >= 1.0:
            return True
        if self.rate <= 0.0:
            return False
        return random.random() < self.rate


class SensitiveFieldFilter(BaseFilter):
    """Filter out records that contain specific sensitive field values.

    Useful for suppressing logs that might contain credentials
    or other sensitive data that slipped through redaction.

    Attributes:
        blocked_values: Values that cause the record to be suppressed.
        field_names: Fields to check for blocked values.
    """

    def __init__(
        self,
        blocked_values: list[str] | None = None,
        field_names: list[str] | None = None,
    ) -> None:
        """Initialize the sensitive field filter.

        Args:
            blocked_values: Values that block the record.
            field_names: Field names to check.
        """
        self.blocked_values = frozenset(blocked_values or [])
        self.field_names = field_names or ["password", "secret", "token"]

    def should_emit(self, record: dict[str, Any]) -> bool:
        """Check if the record contains blocked values."""
        if not self.blocked_values:
            return True

        for field_name in self.field_names:
            value = record.get(field_name)
            if isinstance(value, str) and value in self.blocked_values:
                return False
            # Check nested dicts
            if isinstance(value, dict):
                for v in value.values():
                    if isinstance(v, str) and v in self.blocked_values:
                        return False

        return True


class ContextFilter(BaseFilter):
    """Filter records based on context values.

    Emits only records that match the specified context key-value pairs.

    Attributes:
        required_context: Context keys that must be present.
        excluded_context: Context keys whose presence blocks emission.
    """

    def __init__(
        self,
        required_context: list[str] | None = None,
        excluded_context: list[str] | None = None,
    ) -> None:
        """Initialize the context filter.

        Args:
            required_context: Context keys that must be present.
            excluded_context: Context keys that block emission.
        """
        self.required_context = frozenset(required_context or [])
        self.excluded_context = frozenset(excluded_context or [])

    def should_emit(self, record: dict[str, Any]) -> bool:
        """Check context values against the filter criteria."""
        for key in self.required_context:
            if key not in record or record[key] is None:
                return False

        for key in self.excluded_context:
            if key in record and record[key] is not None:
                return False

        return True


# ── Filter Composition ────────────────────────────────────

def compose_filters(*filters: BaseFilter) -> BaseFilter:
    """Compose multiple filters into a single filter.

    The composed filter emits a record only if ALL constituent
    filters allow it (AND logic).

    Args:
        *filters: Filters to compose.

    Returns:
        A composed BaseFilter instance.

    Example:
        f = compose_filters(
            LevelFilter(min_level="WARNING"),
            ModuleFilter(exclude=["uvicorn"]),
        )
    """
    return _ComposedFilter(list(filters))


class _ComposedFilter(BaseFilter):
    """Internal composed filter using AND logic."""

    def __init__(self, filters: list[BaseFilter]) -> None:
        self._filters = filters

    def should_emit(self, record: dict[str, Any]) -> bool:
        """Emit only if all filters pass."""
        return all(f.should_emit(record) for f in self._filters)


# ── structlog Processor ───────────────────────────────────

def filter_processor(
    filters: list[BaseFilter] | None = None,
) -> Any:
    """Create a structlog processor that applies filters.

    Returns a processor function that checks the event dict
    against the provided filters.

    Args:
        filters: List of BaseFilter instances to apply.

    Returns:
        A structlog processor function.
    """
    active_filters = filters or []

    def _process(
        logger: Any,
        method_name: str,
        event_dict: dict[str, Any],
    ) -> dict[str, Any]:
        for f in active_filters:
            if not f.should_emit(event_dict):
                raise logging.LogRecord(
                    name="", level=0, pathname="", lineno=0,
                    msg="", args=(), exc_info=None,
                )
        return event_dict

    return _process
