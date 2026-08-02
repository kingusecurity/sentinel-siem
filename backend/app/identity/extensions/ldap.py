"""LDAP Extension Point for Sentinel SIEM.

Interface for LDAP/Active Directory providers.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any
from dataclasses import dataclass


@dataclass
class LDAPUserInfo:
    """LDAP user information."""

    dn: str
    username: str
    email: str | None = None
    full_name: str | None = None
    groups: list[str] | None = None
    attributes: dict[str, Any] | None = None


class LDAPProvider(ABC):
    """Abstract LDAP provider interface.

    Implement this interface to add LDAP/Active Directory support.

    Example:
        class ActiveDirectoryProvider(LDAPProvider):
            async def authenticate(self, username: str, password: str) -> bool:
                ...

            async def get_user(self, username: str) -> LDAPUserInfo | None:
                ...
    """

    @abstractmethod
    async def authenticate(
        self,
        username: str,
        password: str,
    ) -> bool:
        """Authenticate user against LDAP.

        Args:
            username: Username.
            password: Password.

        Returns:
            True if authentication successful.
        """
        ...

    @abstractmethod
    async def get_user(
        self,
        username: str,
    ) -> LDAPUserInfo | None:
        """Get user information from LDAP.

        Args:
            username: Username.

        Returns:
            User information or None.
        """
        ...

    async def get_user_groups(
        self,
        username: str,
    ) -> list[str]:
        """Get user's LDAP groups.

        Args:
            username: Username.

        Returns:
            List of group DNs.
        """
        return []

    async def search_users(
        self,
        query: str,
        limit: int = 100,
    ) -> list[LDAPUserInfo]:
        """Search for users in LDAP.

        Args:
            query: Search query.
            limit: Maximum results.

        Returns:
            List of matching users.
        """
        return []

    async def health_check(self) -> bool:
        """Check LDAP connection health.

        Returns:
            True if healthy.
        """
        return True
