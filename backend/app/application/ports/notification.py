"""Notification Ports for Sentinel SIEM.

Interfaces for sending notifications.
No infrastructure dependencies.

Example:
    class NotificationPort(ABC):
        @abstractmethod
        async def send_email(self, to: str, subject: str, body: str) -> None: ...
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any
from dataclasses import dataclass


@dataclass(frozen=True)
class NotificationMessage:
    """Notification message."""

    subject: str
    body: str
    recipient: str
    channel: str
    metadata: dict[str, Any] | None = None


class EmailNotificationPort(ABC):
    """Port for email notifications."""

    @abstractmethod
    async def send_email(
        self,
        to: str,
        subject: str,
        body: str,
        html: bool = False,
    ) -> None:
        """Send an email.

        Args:
            to: Recipient email address.
            subject: Email subject.
            body: Email body.
            html: Whether the body is HTML.
        """
        ...

    @abstractmethod
    async def send_bulk_email(
        self,
        recipients: list[str],
        subject: str,
        body: str,
        html: bool = False,
    ) -> None:
        """Send bulk emails.

        Args:
            recipients: List of recipient email addresses.
            subject: Email subject.
            body: Email body.
            html: Whether the body is HTML.
        """
        ...


class WebhookNotificationPort(ABC):
    """Port for webhook notifications."""

    @abstractmethod
    async def send_webhook(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> None:
        """Send a webhook.

        Args:
            url: The webhook URL.
            payload: The payload to send.
            headers: Optional headers.
        """
        ...


class PushNotificationPort(ABC):
    """Port for push notifications."""

    @abstractmethod
    async def send_push(
        self,
        device_tokens: list[str],
        title: str,
        body: str,
        data: dict[str, Any] | None = None,
    ) -> None:
        """Send push notifications.

        Args:
            device_tokens: List of device tokens.
            title: Notification title.
            body: Notification body.
            data: Optional data payload.
        """
        ...


class SlackNotificationPort(ABC):
    """Port for Slack notifications."""

    @abstractmethod
    async def send_slack_message(
        self,
        channel: str,
        message: str,
        thread_ts: str | None = None,
    ) -> None:
        """Send a Slack message.

        Args:
            channel: The Slack channel.
            message: The message text.
            thread_ts: Optional thread timestamp.
        """
        ...
