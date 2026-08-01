"""Webhook Notifications for Sentinel SIEM.

Webhook notification provider implementation.
"""

from __future__ import annotations

import json
from typing import Any
from dataclasses import dataclass

import httpx

from app.infrastructure.notifications.base import NotificationProvider, NotificationMessage


@dataclass
class WebhookConfig:
    """Webhook configuration."""

    url: str
    secret: str = ""
    timeout: float = 30.0
    headers: dict[str, str] | None = None


class WebhookNotifier(NotificationProvider):
    """Webhook notification provider.

    Example:
        notifier = WebhookNotifier(config)
        await notifier.send(NotificationMessage(
            title="Vulnerability Found",
            body="Critical vulnerability detected",
            severity="high",
        ))
    """

    def __init__(self, config: WebhookConfig) -> None:
        """Initialize the webhook notifier.

        Args:
            config: Webhook configuration.
        """
        self._config = config
        self._client: httpx.AsyncClient | None = None

    async def initialize(self) -> None:
        """Initialize the HTTP client."""
        self._client = httpx.AsyncClient(timeout=self._config.timeout)

    async def close(self) -> None:
        """Close the HTTP client."""
        if self._client:
            await self._client.aclose()

    async def send(self, message: NotificationMessage) -> bool:
        """Send a webhook notification.

        Args:
            message: The notification message.

        Returns:
            True if sent successfully.
        """
        if self._client is None:
            await self.initialize()

        payload = {
            "title": message.title,
            "body": message.body,
            "severity": message.severity,
            "metadata": message.metadata,
        }

        headers = {
            "Content-Type": "application/json",
            **(self._config.headers or {}),
        }

        if self._config.secret:
            import hmac
            import hashlib
            import time

            timestamp = str(int(time.time()))
            signature = hmac.new(
                self._config.secret.encode(),
                f"{timestamp}.{json.dumps(payload)}".encode(),
                hashlib.sha256,
            ).hexdigest()
            headers["X-Webhook-Timestamp"] = timestamp
            headers["X-Webhook-Signature"] = signature

        try:
            response = await self._client.post(
                self._config.url,
                json=payload,
                headers=headers,
            )
            return response.status_code < 400
        except Exception:
            return False
