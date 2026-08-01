"""PluginState value object for Sentinel SIEM.

Immutable value object for plugin states with lifecycle logic.
No infrastructure dependencies.

Example:
    state = PluginState.ACTIVE
    if state.is_operational:
        print("Plugin is operational")
"""

from __future__ import annotations

from dataclasses import dataclass

from app.domain.common.value_object import ValueObject
from app.domain.common.exceptions import ValidationError


@dataclass(frozen=True)
class PluginState(ValueObject):
    """Immutable value object for plugin states.

    Attributes:
        value: The state string.
        is_operational: Whether the plugin is operational in this state.
    """

    value: str
    is_operational: bool

    def __post_init__(self) -> None:
        """Validate the plugin state."""
        if not self.value:
            raise ValidationError("PluginState", "State cannot be empty")

        if len(self.value) > 50:
            raise ValidationError("PluginState", "State too long")

        # Normalize to uppercase
        object.__setattr__(self, "value", self.value.upper().strip())

        # Auto-classify operational status
        operational_states = {"ACTIVE", "PAUSED"}
        object.__setattr__(
            self, "is_operational", self.value in operational_states
        )

    @property
    def is_inactive(self) -> bool:
        return self.value == "INACTIVE"

    @property
    def is_loading(self) -> bool:
        return self.value == "LOADING"

    @property
    def is_active(self) -> bool:
        return self.value == "ACTIVE"

    @property
    def is_paused(self) -> bool:
        return self.value == "PAUSED"

    @property
    def is_error(self) -> bool:
        return self.value == "ERROR"

    @property
    def is_disabled(self) -> bool:
        return self.value == "DISABLED"

    @property
    def can_activate(self) -> bool:
        """Check if the plugin can be activated."""
        return self.value in {"INACTIVE", "PAUSED", "ERROR"}

    @property
    def can_deactivate(self) -> bool:
        """Check if the plugin can be deactivated."""
        return self.value in {"ACTIVE", "PAUSED"}

    def __str__(self) -> str:
        return self.value

    def __repr__(self) -> str:
        return f"PluginState('{self.value}')"

    # Pre-defined states
    @classmethod
    def inactive(cls) -> PluginState:
        return cls("INACTIVE", is_operational=False)

    @classmethod
    def loading(cls) -> PluginState:
        return cls("LOADING", is_operational=False)

    @classmethod
    def active(cls) -> PluginState:
        return cls("ACTIVE", is_operational=True)

    @classmethod
    def paused(cls) -> PluginState:
        return cls("PAUSED", is_operational=True)

    @classmethod
    def error(cls) -> PluginState:
        return cls("ERROR", is_operational=False)

    @classmethod
    def disabled(cls) -> PluginState:
        return cls("DISABLED", is_operational=False)
