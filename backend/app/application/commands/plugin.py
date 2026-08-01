"""Plugin Commands for Sentinel SIEM.

Commands for plugin operations.
No infrastructure dependencies.

Example:
    command = LoadPluginCommand(
        name="vulnerability_scanner",
        version="1.0.0"
    )
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.application.common.command import Command


@dataclass(frozen=True)
class LoadPluginCommand(Command[str]):
    """Command to load a new plugin."""

    name: str = ""
    version: str = ""
    description: str = ""
    config: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ActivatePluginCommand(Command[None]):
    """Command to activate a plugin."""

    plugin_id: str = ""


@dataclass(frozen=True)
class DeactivatePluginCommand(Command[None]):
    """Command to deactivate a plugin."""

    plugin_id: str = ""


@dataclass(frozen=True)
class PausePluginCommand(Command[None]):
    """Command to pause a plugin."""

    plugin_id: str = ""


@dataclass(frozen=True)
class UnloadPluginCommand(Command[None]):
    """Command to unload a plugin."""

    plugin_id: str = ""


@dataclass(frozen=True)
class UpdatePluginConfigCommand(Command[None]):
    """Command to update plugin configuration."""

    plugin_id: str = ""
    config: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class DisablePluginCommand(Command[None]):
    """Command to disable a plugin permanently."""

    plugin_id: str = ""
    reason: str = ""


@dataclass(frozen=True)
class ResetPluginErrorCommand(Command[None]):
    """Command to reset a plugin from error state."""

    plugin_id: str = ""
