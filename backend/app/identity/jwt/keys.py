"""JWT Key Manager for Sentinel SIEM.

Manages cryptographic keys for JWT signing and verification.
"""

from __future__ import annotations

import os
import json
from pathlib import Path
from typing import Any
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.backends import default_backend


@dataclass
class KeyPair:
    """Key pair for JWT operations."""

    private_key: Any
    public_key: Any
    algorithm: str
    key_id: str


class KeyManager:
    """Manages cryptographic keys for JWT.

    Supports RSA and EC key pairs.

    Example:
        key_manager = KeyManager(key_dir="./keys")
        key_pair = key_manager.get_current_key_pair()
    """

    def __init__(
        self,
        key_dir: str = "./keys",
        algorithm: str = "RS256",
    ) -> None:
        """Initialize key manager.

        Args:
            key_dir: Directory to store keys.
            algorithm: Default algorithm.
        """
        self._key_dir = Path(key_dir)
        self._algorithm = algorithm
        self._key_pairs: dict[str, KeyPair] = {}
        self._current_kid: str | None = None

    async def initialize(self) -> None:
        """Initialize key manager.

        Loads or generates keys.
        """
        self._key_dir.mkdir(parents=True, exist_ok=True)

        # Load existing keys or generate new ones
        key_files = list(self._key_dir.glob("*.pem"))

        if not key_files:
            await self._generate_key_pair()
        else:
            await self._load_keys()

    async def _generate_key_pair(self) -> KeyPair:
        """Generate a new key pair.

        Returns:
            Generated key pair.
        """
        import uuid
        kid = str(uuid.uuid4())

        if self._algorithm.startswith("RS"):
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
                backend=default_backend(),
            )
            public_key = private_key.public_key()
        else:
            private_key = ec.generate_private_key(
                ec.SECP256R1(),
                backend=default_backend(),
            )
            public_key = private_key.public_key()

        # Save private key
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        private_path = self._key_dir / f"{kid}.pem"
        private_path.write_bytes(private_pem)

        # Save public key
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        public_path = self._key_dir / f"{kid}.pub"
        public_path.write_bytes(public_pem)

        key_pair = KeyPair(
            private_key=private_key,
            public_key=public_key,
            algorithm=self._algorithm,
            key_id=kid,
        )

        self._key_pairs[kid] = key_pair
        self._current_kid = kid

        return key_pair

    async def _load_keys(self) -> None:
        """Load existing keys from disk."""
        for pem_path in self._key_dir.glob("*.pem"):
            kid = pem_path.stem
            pub_path = self._key_dir / f"{kid}.pub"

            if not pub_path.exists():
                continue

            private_pem = pem_path.read_bytes()
            public_pem = pub_path.read_bytes()

            private_key = serialization.load_pem_private_key(
                private_pem,
                password=None,
                backend=default_backend(),
            )
            public_key = serialization.load_pem_public_key(
                public_pem,
                backend=default_backend(),
            )

            key_pair = KeyPair(
                private_key=private_key,
                public_key=public_key,
                algorithm=self._algorithm,
                key_id=kid,
            )

            self._key_pairs[kid] = key_pair

        # Set current key to most recent
        if self._key_pairs:
            self._current_kid = max(self._key_pairs.keys())

    def get_current_key_pair(self) -> KeyPair:
        """Get the current signing key pair.

        Returns:
            Current key pair.

        Raises:
            RuntimeError: If no keys are available.
        """
        if not self._current_kid or self._current_kid not in self._key_pairs:
            raise RuntimeError("No signing keys available")
        return self._key_pairs[self._current_kid]

    def get_key_pair(self, kid: str) -> KeyPair | None:
        """Get key pair by ID.

        Args:
            kid: Key ID.

        Returns:
            Key pair or None.
        """
        return self._key_pairs.get(kid)

    def get_all_key_pairs(self) -> dict[str, KeyPair]:
        """Get all key pairs.

        Returns:
            Dictionary of key pairs.
        """
        return self._key_pairs.copy()
