"""Base Notification Classes for Sentinel SIEM.

Base classes for notification providers.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class NotificationMessage:
    """Notification message structure."""

    title: str
    body: str
    severity: str = "info"
    metadata: dict[str, Any] = field(default_factory=dict)


class NotificationProvider(ABC):
    """Abstract notification provider interface.

    Example:
        provider = WebhookNotifier(config)
        await provider.send(NotificationMessage(
            title="Alert",
            body="Critical finding detected",
            severity="critical",
        ))
    """

    @abstractmethod
    async def send(self, message: NotificationMessage) -> bool:
        """Send a notification.

        Args:
            message: The notification message.

        Returns:
            True if sent successfully.
        """
        ...
