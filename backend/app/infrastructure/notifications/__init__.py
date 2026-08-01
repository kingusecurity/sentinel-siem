"""Notification infrastructure for Sentinel SIEM.

Email, webhook, and multi-channel notification providers.
"""

from app.infrastructure.notifications.base import NotificationProvider, NotificationMessage
from app.infrastructure.notifications.email import EmailNotifier, EmailConfig
from app.infrastructure.notifications.webhook import WebhookNotifier, WebhookConfig
from app.infrastructure.notifications.notifier import Notifier

__all__ = [
    "NotificationProvider",
    "NotificationMessage",
    "EmailNotifier",
    "EmailConfig",
    "WebhookNotifier",
    "WebhookConfig",
    "Notifier",
]
