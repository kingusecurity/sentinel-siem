"""SAML Extension Point for Sentinel SIEM.

Interface for SAML 2.0 identity providers.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any
from dataclasses import dataclass


@dataclass
class SAMLUserInfo:
    """SAML user information."""

    name_id: str
    email: str | None = None
    name: str | None = None
    groups: list[str] | None = None
    attributes: dict[str, Any] | None = None


class SAMLProvider(ABC):
    """Abstract SAML provider interface.

    Implement this interface to add SAML 2.0 support.

    Example:
        class OktaSAMLProvider(SAMLProvider):
            async def create_authn_request(self) -> str:
                ...

            async def process_response(self, saml_response: str) -> SAMLUserInfo:
                ...
    """

    @abstractmethod
    async def create_authn_request(
        self,
        relay_state: str | None = None,
    ) -> str:
        """Create SAML authentication request.

        Args:
            relay_state: Optional relay state.

        Returns:
            Base64-encoded AuthnRequest.
        """
        ...

    @abstractmethod
    async def process_response(
        self,
        saml_response: str,
    ) -> SAMLUserInfo:
        """Process SAML response.

        Args:
            saml_response: Base64-encoded SAML response.

        Returns:
            User information from SAML assertion.

        Raises:
            ValueError: If response is invalid.
        """
        ...

    @abstractmethod
    def get_metadata(self) -> str:
        """Get SP metadata XML.

        Returns:
            SP metadata XML string.
        """
        ...

    async def validate_signature(
        self,
        signed_data: str,
        signature: str,
        certificate: str,
    ) -> bool:
        """Validate SAML signature.

        Args:
            signed_data: Signed data.
            signature: Signature value.
            certificate: Signing certificate.

        Returns:
            True if valid.
        """
        # Default implementation can be added
        raise NotImplementedError("Signature validation not implemented")
