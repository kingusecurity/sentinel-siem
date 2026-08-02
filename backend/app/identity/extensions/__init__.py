"""Identity Extensions for Sentinel SIEM.

Extension point interfaces for future authentication providers.
"""

from app.identity.extensions.oauth import OAuthProvider
from app.identity.extensions.ldap import LDAPProvider
from app.identity.extensions.saml import SAMLProvider
from app.identity.extensions.webauthn import WebAuthnProvider
from app.identity.extensions.mfa import MFAProvider

__all__ = [
    "OAuthProvider",
    "LDAPProvider",
    "SAMLProvider",
    "WebAuthnProvider",
    "MFAProvider",
]
