"""Email Notifications for Sentinel SIEM.

Email notification provider implementation.
"""

from __future__ import annotations

import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any
from dataclasses import dataclass


@dataclass
class EmailConfig:
    """Email configuration."""

    smtp_host: str = "localhost"
    smtp_port: int = 587
    username: str = ""
    password: str = ""
    use_tls: bool = True
    from_address: str = "sentinel@example.com"


class EmailNotifier:
    """Email notification provider.

    Example:
        notifier = EmailNotifier(config)
        await notifier.send(
            to=["admin@example.com"],
            subject="Vulnerability Alert",
            body="<h1>Critical vulnerability found</h1>",
            is_html=True,
        )
    """

    def __init__(self, config: EmailConfig) -> None:
        """Initialize the email notifier.

        Args:
            config: Email configuration.
        """
        self._config = config

    async def send(
        self,
        to: list[str],
        subject: str,
        body: str,
        is_html: bool = False,
        cc: list[str] | None = None,
        bcc: list[str] | None = None,
    ) -> bool:
        """Send an email.

        Args:
            to: Recipient email addresses.
            subject: Email subject.
            body: Email body.
            is_html: Whether body is HTML.
            cc: Optional CC recipients.
            bcc: Optional BCC recipients.

        Returns:
            True if sent successfully.
        """
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = self._config.from_address
        msg["To"] = ", ".join(to)

        if cc:
            msg["Cc"] = ", ".join(cc)

        content_type = "html" if is_html else "plain"
        msg.attach(MIMEText(body, content_type))

        recipients = to + (cc or []) + (bcc or [])

        try:
            with smtplib.SMTP(self._config.smtp_host, self._config.smtp_port) as server:
                if self._config.use_tls:
                    server.starttls()
                if self._config.username:
                    server.login(self._config.username, self._config.password)
                server.sendmail(self._config.from_address, recipients, msg.as_string())
            return True
        except Exception:
            return False
