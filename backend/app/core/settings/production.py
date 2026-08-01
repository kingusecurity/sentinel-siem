"""Production environment settings for Sentinel SIEM.

These settings enforce strict security and reliability:
- Debug mode disabled
- JSON structured logging
- Full security constraints
- Optimized resource usage
- No placeholder secrets allowed
"""

from __future__ import annotations

from pydantic import model_validator

from app.core.settings.base import BaseAppSettings


class ProductionSettings(BaseAppSettings):
    """Production environment configuration.

    Enforces the strictest security and operational constraints.
    All secrets must be provided via environment variables — no
    placeholders are allowed.
    """

    model_config = {"env_prefix": "", "env_file": ".env", "extra": "ignore"}

    def __init__(self, **kwargs: object) -> None:
        """Initialize with production-specific overrides."""
        prod_overrides = {
            "application__ENV": "production",
            "application__DEBUG": False,
            "application__LOG_LEVEL": "WARNING",
            "application__LOG_FORMAT": "json",
            "api__WORKERS": 4,
            "database__POOL_SIZE": 20,
            "database__MAX_OVERFLOW": 10,
            "database__ECHO": False,
            "jwt__ACCESS_TOKEN_EXPIRE_MINUTES": 15,
            "jwt__REFRESH_TOKEN_EXPIRE_DAYS": 7,
            "password_policy__MIN_LENGTH": 12,
            "account_lockout__ATTEMPTS": 5,
            "account_lockout__DURATION_MINUTES": 15,
            "rate_limit__ENABLED": True,
            "logging__LEVEL": "WARNING",
            "logging__FORMAT": "json",
            "logging__REDACT_PII": True,
        }
        for key, value in prod_overrides.items():
            if key not in kwargs:
                kwargs[key] = value
        super().__init__(**kwargs)

    @model_validator(mode="after")
    def validate_production_security(self) -> ProductionSettings:
        """Enforce strict security requirements for production."""
        placeholder_secrets = {
            "change-me-to-a-random-64-char-string",
            "CHANGE_ME_TO_A_SECURE_RANDOM_64_CHAR_STRING",
            "dev-secret-key-not-for-production-use-1234567890abcdef",
            "dev-jwt-secret-not-for-production-use-1234567890abcdef",
        }

        # SECRET_KEY must be real
        if self.application.SECRET_KEY in placeholder_secrets:
            raise ValueError(
                "Production SECRET_KEY must be a real secret, not a placeholder. "
                "Generate one with: python -c \"import secrets; print(secrets.token_urlsafe(64))\""
            )

        # JWT_SECRET_KEY must be real
        if self.jwt.SECRET_KEY in placeholder_secrets:
            raise ValueError(
                "Production JWT_SECRET_KEY must be a real secret, not a placeholder. "
                "Generate one with: python -c \"import secrets; print(secrets.token_urlsafe(64))\""
            )

        # Debug must be off
        if self.application.DEBUG:
            raise ValueError("Production must have DEBUG=False")

        # Database must not use SQLite
        if "sqlite" in self.database.URL:
            raise ValueError("Production cannot use SQLite database")

        # CORS origins must be HTTPS in production
        for origin in self.cors.ORIGINS:
            if origin.startswith("http://") and "localhost" not in origin:
                raise ValueError(
                    f"Production CORS origin must use HTTPS: {origin}"
                )

        return self
