"""MFA Extension Point for Sentinel SIEM.

Interface for Multi-Factor Authentication.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any
from dataclasses import dataclass
from enum import Enum


class MFAMethod(str, Enum):
    """MFA method types."""

    TOTP = "totp"
    SMS = "sms"
    EMAIL = "email"
    PUSH = "push"
    WEBAUTHN = "webauthn"
    BACKUP_CODES = "backup_codes"


@dataclass
class MFASetupResult:
    """MFA setup result."""

    method: MFAMethod
    secret: str | None = None
    qr_code_url: str | None = None
    backup_codes: list[str] | None = None
    verification_url: str | None = None


class MFAProvider(ABC):
    """Abstract MFA provider interface.

    Implement this interface to add MFA support.

    Example:
        class TOTPProvider(MFAProvider):
            async def setup(self, user_id: str) -> MFASetupResult:
                ...

            async def verify(self, user_id: str, code: str) -> bool:
                ...

            async def enable(self, user_id: str) -> bool:
                ...
    """

    @abstractmethod
    def get_method(self) -> MFAMethod:
        """Get MFA method.

        Returns:
            MFA method type.
        """
        ...

    @abstractmethod
    async def setup(
        self,
        user_id: str,
        **kwargs: Any,
    ) -> MFASetupResult:
        """Setup MFA for user.

        Args:
            user_id: User ID.
            **kwargs: Additional setup parameters.

        Returns:
            Setup result with secret/QR code.
        """
        ...

    @abstractmethod
    async def verify(
        self,
        user_id: str,
        code: str,
    ) -> bool:
        """Verify MFA code.

        Args:
            user_id: User ID.
            code: MFA code.

        Returns:
            True if code is valid.
        """
        ...

    @abstractmethod
    async def enable(
        self,
        user_id: str,
    ) -> bool:
        """Enable MFA for user.

        Args:
            user_id: User ID.

        Returns:
            True if enabled.
        """
        ...

    @abstractmethod
    async def disable(
        self,
        user_id: str,
    ) -> bool:
        """Disable MFA for user.

        Args:
            user_id: User ID.

        Returns:
            True if disabled.
        """
        ...

    async def is_enabled(
        self,
        user_id: str,
    ) -> bool:
        """Check if MFA is enabled for user.

        Args:
            user_id: User ID.

        Returns:
            True if enabled.
        """
        return False

    async def generate_backup_codes(
        self,
        user_id: str,
        count: int = 10,
    ) -> list[str]:
        """Generate backup codes.

        Args:
            user_id: User ID.
            count: Number of codes to generate.

        Returns:
            List of backup codes.
        """
        return []

    async def verify_backup_code(
        self,
        user_id: str,
        code: str,
    ) -> bool:
        """Verify a backup code.

        Args:
            user_id: User ID.
            code: Backup code.

        Returns:
            True if valid.
        """
        return False
