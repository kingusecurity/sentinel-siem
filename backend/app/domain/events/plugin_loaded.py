"""PluginLoaded event for Sentinel SIEM.

Event emitted when a plugin is loaded.
No infrastructure dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.domain.common.domain_event import DomainEvent
from app.domain.entities.plugin import PluginId


@dataclass(frozen=True)
class PluginLoaded(DomainEvent):
    """Event emitted when a plugin is loaded.

    Attributes:
        plugin_id: The loaded plugin's ID.
        name: The plugin name.
        version: The plugin version.
        loaded_at: When the plugin was loaded.
    """

    plugin_id: PluginId = field(default_factory=PluginId.generate)
    name: str = ""
    version: str = ""
    loaded_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
