"""Notifier for Sentinel SIEM.

Multi-channel notification manager.
"""

from __future__ import annotations

from typing import Any

from app.infrastructure.notifications.base import NotificationProvider, NotificationMessage


class Notifier:
    """Multi-channel notification manager.

    Example:
        notifier = Notifier()
        notifier.add_provider("email", email_provider)
        notifier.add_provider("webhook", webhook_provider)

        await notifier.notify(NotificationMessage(
            title="Security Alert",
            body="Critical vulnerability found",
            severity="critical",
        ), channels=["email", "webhook"])
    """

    def __init__(self) -> None:
        """Initialize the notifier."""
        self._providers: dict[str, NotificationProvider] = {}

    def add_provider(self, name: str, provider: NotificationProvider) -> None:
        """Add a notification provider.

        Args:
            name: Provider name.
            provider: The notification provider.
        """
        self._providers[name] = provider

    def remove_provider(self, name: str) -> None:
        """Remove a notification provider.

        Args:
            name: Provider name.
        """
        self._providers.pop(name, None)

    async def notify(
        self,
        message: NotificationMessage,
        channels: list[str] | None = None,
    ) -> dict[str, bool]:
        """Send notification to specified channels.

        Args:
            message: The notification message.
            channels: List of channel names. If None, sends to all.

        Returns:
            Dict of channel name to success status.
        """
        results = {}
        target_channels = channels or list(self._providers.keys())

        for channel in target_channels:
            provider = self._providers.get(channel)
            if provider:
                try:
                    results[channel] = await provider.send(message)
                except Exception:
                    results[channel] = False

        return results

    async def close(self) -> None:
        """Close all providers."""
        for provider in self._providers.values():
            if hasattr(provider, "close"):
                await provider.close()
