"""JWT Module for Sentinel SIEM.

JSON Web Token generation and validation.
"""

from app.identity.jwt.generator import JWTGenerator
from app.identity.jwt.validator import JWTValidator
from app.identity.jwt.claims import JWTClaims, TokenPair
from app.identity.jwt.keys import KeyManager
from app.identity.jwt.algorithms import AlgorithmManager

__all__ = [
    "JWTGenerator",
    "JWTValidator",
    "JWTClaims",
    "TokenPair",
    "KeyManager",
    "AlgorithmManager",
]
