"""Plugin Queries for Sentinel SIEM.

Queries for plugin read operations.
No infrastructure dependencies.

Example:
    query = GetPluginByIdQuery(plugin_id="plugin-1")
    query = ListPluginsQuery(page=1, page_size=20)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.application.common.query import Query
from app.application.common.pagination import PaginationParams


@dataclass(frozen=True)
class GetPluginByIdQuery(Query[dict]):
    """Query to get a plugin by ID."""

    plugin_id: str = ""


@dataclass(frozen=True)
class GetPluginByNameQuery(Query[dict | None]):
    """Query to get a plugin by name."""

    name: str = ""


@dataclass(frozen=True)
class ListPluginsQuery(Query[list[dict]]):
    """Query to list all plugins with pagination."""

    pagination: PaginationParams = field(default_factory=PaginationParams)
    state: str | None = None


@dataclass(frozen=True)
class GetActivePluginsQuery(Query[list[dict]]):
    """Query to get all active plugins."""

    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class GetPluginsByStateQuery(Query[list[dict]]):
    """Query to get plugins by state."""

    state: str = ""
    pagination: PaginationParams = field(default_factory=PaginationParams)


@dataclass(frozen=True)
class CountPluginsQuery(Query[int]):
    """Query to count total plugins."""

    state: str | None = None


@dataclass(frozen=True)
class GetPluginStatisticsQuery(Query[dict]):
    """Query to get plugin statistics."""

    pass
