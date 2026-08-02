# Sentinel SIEM Identity & Authentication

Enterprise-grade authentication system following Clean Architecture principles.

## Overview

The Identity module provides production-ready authentication, authorization, and session management for Sentinel SIEM.

## Architecture

```
identity/
├── models/           # Domain models (User, Role, Permission, Session)
├── services/         # Application services
├── jwt/              # JWT token generation and validation
├── password/         # Password hashing and policy
├── sessions/         # Session management
├── security/         # Login security, lockout, throttling
├── audit/            # Audit logging
└── extensions/       # Future extension points
```

## Authentication Flow

```
1. Client sends login request (email + password)
2. AuthenticationService validates credentials
3. Checks account lockout status
4. Checks rate limiting
5. Verifies password with Argon2id
6. Records login attempt
7. Generates JWT token pair
8. Returns access_token + refresh_token
```

## Token Lifecycle

### Access Tokens
- **Duration**: 1 hour (configurable)
- **Contains**: User ID, roles, permissions, organization
- **Used for**: API authentication
- **Stateless**: Validated without database lookup

### Refresh Tokens
- **Duration**: 30 days (configurable)
- **Used for**: Obtaining new access tokens
- **Rotation**: Each use generates new refresh token
- **Family tracking**: Detects token reuse attacks

### Token Rotation
```
1. Client sends refresh request with refresh_token
2. Service validates token and checks revocation
3. Verifies token family (detects reuse)
4. Generates new token pair
5. Revokes old refresh token
6. Returns new tokens
```

## Session Management

### Features
- Multiple active sessions per user
- Session metadata (device, IP, user agent)
- Session revocation (single or all)
- Automatic expiration
- Activity tracking

### Session Data
```python
{
    "session_id": "uuid",
    "user_id": "uuid",
    "ip_address": "192.168.1.100",
    "device_name": "Chrome on macOS",
    "device_type": "web",
    "created_at": "2024-01-01T00:00:00Z",
    "last_activity_at": "2024-01-01T01:00:00Z",
    "is_active": true
}
```

## Password Policy

### Default Policy
- Minimum 12 characters
- Maximum 128 characters
- Requires uppercase letter
- Requires lowercase letter
- Requires digit
- Requires special character
- Minimum 8 unique characters
- Checks common patterns
- 12 password history
- 90 day expiration

### Policy Levels
```python
# Minimal (development)
PasswordPolicy.minimal()

# Default (production)
PasswordPolicy()

# Strict (high security)
PasswordPolicy.strict()
```

## JWT Claims

### Standard Claims
```json
{
    "sub": "user-id",
    "iss": "sentinel-siem",
    "aud": "sentinel-siem-api",
    "exp": 1704067200,
    "iat": 1704063600,
    "nbf": 1704063600,
    "jti": "unique-token-id"
}
```

### Custom Claims
```json
{
    "sid": "session-id",
    "roles": ["admin", "analyst"],
    "permissions": ["assessments:read", "assessments:create"],
    "organization_id": "org-uuid",
    "license_level": "enterprise",
    "token_type": "access",
    "version": 1
}
```

## Login Security

### Account Lockout
- Default: 5 failed attempts
- Lockout duration: 30 minutes
- Automatic unlock after duration
- Manual unlock available

### Rate Limiting
- Per email: 10 attempts per 5 minutes
- Per IP: 10 attempts per 5 minutes
- Configurable windows and limits

### Suspicious Activity Detection
- Multiple failed attempts from same IP
- Login from new device
- Login from unusual location
- Token reuse detection

## Audit Events

| Event Type | Description |
|------------|-------------|
| `login_success` | Successful login |
| `login_failed` | Failed login attempt |
| `logout` | User logout |
| `password_changed` | Password changed |
| `password_reset_requested` | Password reset requested |
| `account_locked` | Account locked |
| `account_unlocked` | Account unlocked |
| `session_created` | Session created |
| `session_revoked` | Session revoked |
| `token_refreshed` | Token refreshed |
| `token_refresh_abuse` | Token reuse detected |

## Security Events

| Event Type | Description |
|------------|-------------|
| `brute_force_attempt` | Multiple failed attempts |
| `credential_stuffing` | Credential stuffing detected |
| `suspicious_login` | Suspicious login detected |
| `token_theft` | Token theft suspected |
| `session_hijack` | Session hijack suspected |
| `permission_denied` | Permission denied |

## Extension Points

### OAuth2/OpenID Connect
```python
class MyOAuthProvider(OAuthProvider):
    async def get_authorization_url(self, state: str) -> str:
        ...
    async def exchange_code(self, code: str) -> OAuthTokenResponse:
        ...
    async def get_user_info(self, access_token: str) -> OAuthUserInfo:
        ...
```

### LDAP/Active Directory
```python
class MyLDAPProvider(LDAPProvider):
    async def authenticate(self, username: str, password: str) -> bool:
        ...
    async def get_user(self, username: str) -> LDAPUserInfo | None:
        ...
```

### SAML 2.0
```python
class MySAMLProvider(SAMLProvider):
    async def create_authn_request(self) -> str:
        ...
    async def process_response(self, saml_response: str) -> SAMLUserInfo:
        ...
```

### WebAuthn/Passkeys
```python
class MyWebAuthnProvider(WebAuthnProvider):
    async def begin_registration(self, user_id: str) -> WebAuthnRegistrationOptions:
        ...
    async def complete_registration(self, attestation: dict) -> WebAuthnCredential:
        ...
```

### MFA
```python
class MyMFAProvider(MFAProvider):
    async def setup(self, user_id: str) -> MFASetupResult:
        ...
    async def verify(self, user_id: str, code: str) -> bool:
        ...
```

## API Endpoints

### Authentication
```
POST   /api/v1/auth/login          # Login
POST   /api/v1/auth/logout         # Logout
POST   /api/v1/auth/refresh        # Refresh tokens
POST   /api/v1/auth/change-password # Change password
POST   /api/v1/auth/reset-password  # Reset password
```

### Users
```
GET    /api/v1/users               # List users
GET    /api/v1/users/{id}          # Get user
POST   /api/v1/users               # Create user
PUT    /api/v1/users/{id}          # Update user
DELETE /api/v1/users/{id}          # Delete user
```

### Sessions
```
GET    /api/v1/sessions            # List sessions
DELETE /api/v1/sessions/{id}       # Revoke session
DELETE /api/v1/sessions            # Revoke all sessions
```

## Configuration

```python
# JWT Configuration
JWT_CONFIG = {
    "algorithm": "RS256",
    "access_token_ttl": 3600,
    "refresh_token_ttl": 2592000,
    "issuer": "sentinel-siem",
    "audience": "sentinel-siem-api",
}

# Password Policy
PASSWORD_CONFIG = {
    "min_length": 12,
    "require_uppercase": True,
    "require_lowercase": True,
    "require_digit": True,
    "require_special": True,
    "history_count": 12,
    "max_age_days": 90,
}

# Lockout Configuration
LOCKOUT_CONFIG = {
    "max_failed_attempts": 5,
    "lockout_duration_minutes": 30,
}

# Session Configuration
SESSION_CONFIG = {
    "session_duration_hours": 24,
    "max_sessions_per_user": 10,
    "cleanup_interval_seconds": 3600,
}
```

## Security Considerations

1. **Password Hashing**: Argon2id with configurable parameters
2. **Token Rotation**: Refresh tokens are rotated on use
3. **Family Tracking**: Detects token reuse attacks
4. **Rate Limiting**: Prevents brute force attacks
5. **Account Lockout**: Temporary lock after failed attempts
6. **Audit Logging**: All security events are logged
7. **Device Tracking**: Identifies new devices
8. **Session Management**: Multiple session support with revocation

## Best Practices

1. Use RS256 for JWT signing (asymmetric)
2. Store refresh tokens hashed (SHA-256)
3. Implement token rotation for refresh tokens
4. Log all authentication events
5. Use HTTPS only
6. Set secure cookie flags
7. Implement CORS properly
8. Use short-lived access tokens
9. Implement proper error responses
10. Never expose internal errors to clients
