"""JWT Algorithms for Sentinel SIEM.

JWT algorithm support and configuration.
"""

from __future__ import annotations

from enum import Enum
from typing import Any


class JWTAlgorithm(str, Enum):
    """JWT algorithm enumeration."""

    HS256 = "HS256"
    HS384 = "HS384"
    HS512 = "HS512"
    RS256 = "RS256"
    RS384 = "RS384"
    RS512 = "RS512"
    ES256 = "ES256"
    ES384 = "ES384"
    ES512 = "ES512"


class AlgorithmManager:
    """Manages JWT algorithms.

    Example:
        manager = AlgorithmManager()
        algorithm = manager.get_algorithm("RS256")
    """

    SUPPORTED_ALGORITHMS = {
        JWTAlgorithm.HS256,
        JWTAlgorithm.HS384,
        JWTAlgorithm.HS512,
        JWTAlgorithm.RS256,
        JWTAlgorithm.RS384,
        JWTAlgorithm.RS512,
        JWTAlgorithm.ES256,
        JWTAlgorithm.ES384,
        JWTAlgorithm.ES512,
    }

    SYMMETRIC_ALGORITHMS = {
        JWTAlgorithm.HS256,
        JWTAlgorithm.HS384,
        JWTAlgorithm.HS512,
    }

    ASYMMETRIC_ALGORITHMS = {
        JWTAlgorithm.RS256,
        JWTAlgorithm.RS384,
        JWTAlgorithm.RS512,
        JWTAlgorithm.ES256,
        JWTAlgorithm.ES384,
        JWTAlgorithm.ES512,
    }

    @classmethod
    def is_supported(cls, algorithm: str) -> bool:
        """Check if algorithm is supported.

        Args:
            algorithm: Algorithm name.

        Returns:
            True if supported.
        """
        try:
            alg = JWTAlgorithm(algorithm)
            return alg in cls.SUPPORTED_ALGORITHMS
        except ValueError:
            return False

    @classmethod
    def is_symmetric(cls, algorithm: str) -> bool:
        """Check if algorithm is symmetric.

        Args:
            algorithm: Algorithm name.

        Returns:
            True if symmetric.
        """
        try:
            alg = JWTAlgorithm(algorithm)
            return alg in cls.SYMMETRIC_ALGORITHMS
        except ValueError:
            return False

    @classmethod
    def is_asymmetric(cls, algorithm: str) -> bool:
        """Check if algorithm is asymmetric.

        Args:
            algorithm: Algorithm name.

        Returns:
            True if asymmetric.
        """
        try:
            alg = JWTAlgorithm(algorithm)
            return alg in cls.ASYMMETRIC_ALGORITHMS
        except ValueError:
            return False

    @classmethod
    def get_recommended(cls) -> str:
        """Get recommended algorithm.

        Returns:
            Recommended algorithm name.
        """
        return JWTAlgorithm.RS256

    @classmethod
    def get_all_supported(cls) -> list[str]:
        """Get list of all supported algorithms.

        Returns:
            List of algorithm names.
        """
        return [alg.value for alg in cls.SUPPORTED_ALGORITHMS]
