"""Plugin aggregate root for Sentinel SIEM.

Core aggregate for security plugins. Manages plugin lifecycle
and configuration.

No infrastructure dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.domain.common.aggregate import AggregateRoot
from app.domain.common.identifier import Identifier
from app.domain.common.domain_event import DomainEvent
from app.domain.common.exceptions import BusinessRuleError, ValidationError
from app.domain.common.constants import MAX_NAME_LENGTH
from app.domain.value_objects.plugin_state import PluginState


class PluginId(Identifier):
    """Strongly typed identifier for plugins."""
    pass


@dataclass
class Plugin(AggregateRoot):
    """Plugin aggregate root.

    Manages the lifecycle of security plugins.

    Business Rules:
    - A plugin must have a name and version
    - Plugin state transitions must follow the allowed path
    - Disabled plugins cannot be activated
    - Error plugins require reset before activation
    """

    id: PluginId = field(default_factory=PluginId.generate)
    name: str = ""
    version: str = ""
    description: str = ""
    state: PluginState = field(default_factory=PluginState.inactive)
    config: dict[str, Any] = field(default_factory=dict)
    dependencies: list[str] = field(default_factory=list)
    error_message: str | None = None
    loaded_at: datetime | None = None
    last_error_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        """Validate the plugin."""
        if not self.name:
            raise ValidationError("Plugin.name", "Name cannot be empty")

        if len(self.name) > MAX_NAME_LENGTH:
            raise ValidationError(
                "Plugin.name",
                f"Name exceeds maximum length of {MAX_NAME_LENGTH}"
            )

        if not self.version:
            raise ValidationError("Plugin.version", "Version cannot be empty")

    @classmethod
    def create(
        cls,
        name: str,
        version: str,
        description: str = "",
    ) -> Plugin:
        """Create a new plugin.

        Args:
            name: The plugin name.
            version: The plugin version.
            description: Optional description.

        Returns:
            A new Plugin instance.
        """
        return cls(
            name=name,
            version=version,
            description=description,
        )

    def activate(self) -> None:
        """Activate the plugin.

        Business Rules:
        - Plugin must be INACTIVE, PAUSED, or ERROR state
        - Plugin cannot be DISABLED
        """
        if not self.state.can_activate:
            raise BusinessRuleError(
                "plugin_activate",
                f"Cannot activate plugin in {self.state} state"
            )

        self.state = PluginState.active()
        self.loaded_at = datetime.now(timezone.utc)
        self.error_message = None
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

        self.add_event(PluginActivated(
            plugin_id=self.id,
            name=self.name,
        ))

    def deactivate(self) -> None:
        """Deactivate the plugin.

        Business Rules:
        - Plugin must be ACTIVE or PAUSED state
        """
        if not self.state.can_deactivate:
            raise BusinessRuleError(
                "plugin_deactivate",
                f"Cannot deactivate plugin in {self.state} state"
            )

        self.state = PluginState.inactive()
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

    def pause(self) -> None:
        """Pause the plugin.

        Business Rules:
        - Plugin must be ACTIVE state
        """
        if not self.state.is_active:
            raise BusinessRuleError(
                "plugin_pause",
                f"Cannot pause plugin in {self.state} state"
            )

        self.state = PluginState.paused()
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

    def record_error(self, error_message: str) -> None:
        """Record an error state."""
        self.state = PluginState.error()
        self.error_message = error_message
        self.last_error_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

    def disable(self) -> None:
        """Disable the plugin permanently."""
        self.state = PluginState.disabled()
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

    def update_config(self, config: dict[str, Any]) -> None:
        """Update plugin configuration."""
        self.config.update(config)
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

    @property
    def is_active(self) -> bool:
        return self.state.is_active

    @property
    def is_operational(self) -> bool:
        return self.state.is_operational

    @property
    def has_error(self) -> bool:
        return self.state.is_error


@dataclass(frozen=True)
class PluginActivated(DomainEvent):
    """Event emitted when a plugin is activated."""
    plugin_id: PluginId = field(default_factory=PluginId.generate)
    name: str = ""
