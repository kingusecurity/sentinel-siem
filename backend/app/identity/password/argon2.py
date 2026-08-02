"""Argon2 Password Hasher for Sentinel SIEM.

Argon2id password hashing implementation.
"""

from __future__ import annotations

from argon2 import PasswordHasher as Argon2PH
from argon2.exceptions import VerifyMismatchError, InvalidHashError


class Argon2Hasher:
    """Argon2id password hasher.

    Provides secure password hashing using Argon2id algorithm.

    Example:
        hasher = Argon2Hasher()
        hashed = hasher.hash("secure_password")
        is_valid = hasher.verify(hashed, "secure_password")
    """

    def __init__(
        self,
        time_cost: int = 3,
        memory_cost: int = 65536,  # 64 MB
        parallelism: int = 4,
        hash_len: int = 32,
        salt_len: int = 16,
    ) -> None:
        """Initialize Argon2 hasher.

        Args:
            time_cost: Number of iterations.
            memory_cost: Memory usage in KB.
            parallelism: Number of parallel threads.
            hash_len: Length of the hash.
            salt_len: Length of the salt.
        """
        self._hasher = Argon2PH(
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=hash_len,
            salt_len=salt_len,
        )

    def hash(self, password: str) -> str:
        """Hash a password.

        Args:
            password: Plain text password.

        Returns:
            Hashed password string.
        """
        return self._hasher.hash(password)

    def verify(self, hashed_password: str, password: str) -> bool:
        """Verify a password against hash.

        Args:
            hashed_password: Stored hash.
            password: Password to verify.

        Returns:
            True if password matches.
        """
        try:
            self._hasher.verify(hashed_password, password)
            return True
        except VerifyMismatchError:
            return False
        except InvalidHashError:
            return False

    def needs_rehash(self, hashed_password: str) -> bool:
        """Check if hash needs to be rehashed.

        Args:
            hashed_password: Stored hash.

        Returns:
            True if rehashing is needed.
        """
        return self._hasher.check_needs_rehash(hashed_password)


class PasswordHasher:
    """Password hasher factory.

    Provides a unified interface for password hashing.

    Example:
        hasher = PasswordHasher()
        hashed = hasher.hash("password")
    """

    def __init__(self, algorithm: str = "argon2") -> None:
        """Initialize password hasher.

        Args:
            algorithm: Hashing algorithm to use.
        """
        if algorithm == "argon2":
            self._hasher = Argon2Hasher()
        else:
            raise ValueError(f"Unsupported algorithm: {algorithm}")

    def hash(self, password: str) -> str:
        """Hash a password.

        Args:
            password: Plain text password.

        Returns:
            Hashed password string.
        """
        return self._hasher.hash(password)

    def verify(self, hashed_password: str, password: str) -> bool:
        """Verify a password against hash.

        Args:
            hashed_password: Stored hash.
            password: Password to verify.

        Returns:
            True if password matches.
        """
        return self._hasher.verify(hashed_password, password)

    def needs_rehash(self, hashed_password: str) -> bool:
        """Check if hash needs to be rehashed.

        Args:
            hashed_password: Stored hash.

        Returns:
            True if rehashing is needed.
        """
        return self._hasher.needs_rehash(hashed_password)
