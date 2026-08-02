"""WebAuthn Extension Point for Sentinel SIEM.

Interface for WebAuthn/Passkey providers.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any
from dataclasses import dataclass


@dataclass
class WebAuthnCredential:
    """WebAuthn credential."""

    credential_id: str
    public_key: str
    sign_count: int
    aaguid: str | None = None
    transports: list[str] | None = None


@dataclass
class WebAuthnRegistrationOptions:
    """WebAuthn registration options."""

    challenge: str
    rp_name: str
    rp_id: str
    user_id: str
    user_name: str
    user_display_name: str
    pub_key_cred_params: list[dict[str, Any]] | None = None
    timeout: int = 60000
    attestation: str = "direct"


@dataclass
class WebAuthnAuthenticationOptions:
    """WebAuthn authentication options."""

    challenge: str
    rp_id: str
    timeout: int = 60000
    allow_credentials: list[dict[str, Any]] | None = None


class WebAuthnProvider(ABC):
    """Abstract WebAuthn provider interface.

    Implement this interface to add WebAuthn/Passkey support.

    Example:
        class PasskeyProvider(WebAuthnProvider):
            async def begin_registration(self, user_id: str) -> WebAuthnRegistrationOptions:
                ...

            async def complete_registration(self, attestation: dict) -> WebAuthnCredential:
                ...

            async def begin_authentication(self, user_id: str) -> WebAuthnAuthenticationOptions:
                ...

            async def complete_authentication(self, assertion: dict) -> bool:
                ...
    """

    @abstractmethod
    async def begin_registration(
        self,
        user_id: str,
        user_name: str,
        user_display_name: str,
    ) -> WebAuthnRegistrationOptions:
        """Begin WebAuthn registration.

        Args:
            user_id: User ID.
            user_name: Username.
            user_display_name: Display name.

        Returns:
            Registration options.
        """
        ...

    @abstractmethod
    async def complete_registration(
        self,
        attestation: dict[str, Any],
    ) -> WebAuthnCredential:
        """Complete WebAuthn registration.

        Args:
            attestation: Attestation response from client.

        Returns:
            Registered credential.

        Raises:
            ValueError: If attestation is invalid.
        """
        ...

    @abstractmethod
    async def begin_authentication(
        self,
        user_id: str | None = None,
    ) -> WebAuthnAuthenticationOptions:
        """Begin WebAuthn authentication.

        Args:
            user_id: Optional user ID for specific credential.

        Returns:
            Authentication options.
        """
        ...

    @abstractmethod
    async def complete_authentication(
        self,
        assertion: dict[str, Any],
    ) -> bool:
        """Complete WebAuthn authentication.

        Args:
            assertion: Assertion response from client.

        Returns:
            True if authentication successful.

        Raises:
            ValueError: If assertion is invalid.
        """
        ...

    async def get_user_credentials(
        self,
        user_id: str,
    ) -> list[WebAuthnCredential]:
        """Get user's registered credentials.

        Args:
            user_id: User ID.

        Returns:
            List of credentials.
        """
        return []

    async def remove_credential(
        self,
        user_id: str,
        credential_id: str,
    ) -> bool:
        """Remove a credential.

        Args:
            user_id: User ID.
            credential_id: Credential ID.

        Returns:
            True if removed.
        """
        return False
