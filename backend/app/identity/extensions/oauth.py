"""OAuth Extension Point for Sentinel SIEM.

Interface for OAuth2/OpenID Connect providers.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any
from dataclasses import dataclass


@dataclass
class OAuthUserInfo:
    """OAuth user information."""

    provider: str
    provider_user_id: str
    email: str
    name: str | None = None
    avatar_url: str | None = None
    email_verified: bool = False
    raw_data: dict[str, Any] | None = None


@dataclass
class OAuthTokenResponse:
    """OAuth token response."""

    access_token: str
    token_type: str
    expires_in: int
    refresh_token: str | None = None
    scope: str | None = None
    id_token: str | None = None


class OAuthProvider(ABC):
    """Abstract OAuth provider interface.

    Implement this interface to add OAuth2/OpenID Connect support.

    Example:
        class GoogleOAuthProvider(OAuthProvider):
            async def get_authorization_url(self, state: str) -> str:
                ...

            async def exchange_code(self, code: str) -> OAuthTokenResponse:
                ...

            async def get_user_info(self, access_token: str) -> OAuthUserInfo:
                ...
    """

    @abstractmethod
    def get_provider_name(self) -> str:
        """Get provider name.

        Returns:
            Provider name (e.g., 'google', 'github').
        """
        ...

    @abstractmethod
    async def get_authorization_url(
        self,
        state: str,
        redirect_uri: str | None = None,
    ) -> str:
        """Get authorization URL for redirect.

        Args:
            state: CSRF state parameter.
            redirect_uri: Optional redirect URI.

        Returns:
            Authorization URL.
        """
        ...

    @abstractmethod
    async def exchange_code(
        self,
        code: str,
        redirect_uri: str | None = None,
    ) -> OAuthTokenResponse:
        """Exchange authorization code for tokens.

        Args:
            code: Authorization code.
            redirect_uri: Redirect URI.

        Returns:
            Token response.
        """
        ...

    @abstractmethod
    async def get_user_info(
        self,
        access_token: str,
    ) -> OAuthUserInfo:
        """Get user information from provider.

        Args:
            access_token: Access token.

        Returns:
            User information.
        """
        ...

    async def refresh_token(
        self,
        refresh_token: str,
    ) -> OAuthTokenResponse:
        """Refresh access token.

        Args:
            refresh_token: Refresh token.

        Returns:
            New token response.

        Raises:
            NotImplementedError: If not supported.
        """
        raise NotImplementedError("Token refresh not supported")

    async def revoke_token(
        self,
        token: str,
    ) -> bool:
        """Revoke a token.

        Args:
            token: Token to revoke.

        Returns:
            True if revoked.

        Raises:
            NotImplementedError: If not supported.
        """
        raise NotImplementedError("Token revocation not supported")
