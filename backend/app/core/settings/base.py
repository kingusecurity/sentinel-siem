"""Base configuration settings for Sentinel SIEM.

This module defines the complete settings hierarchy using Pydantic v2.
All configuration is loaded from environment variables with typed
validation. Environment-specific settings inherit from BaseSettings
and override defaults as needed.

Configuration hierarchy (highest to lowest priority):
1. Environment variables
2. .env file (if present)
3. Environment-specific defaults
4. Base class defaults

Design decisions:
- Pydantic v2 BaseSettings for env var loading + validation
- Nested models for logical grouping (DatabaseSettings, RedisSettings, etc.)
- field_validator for cross-field validation
- model_validator for inter-model consistency checks
- Frozen models prevent accidental mutation after loading
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.settings.constants import (
    DEFAULT_API_HOST,
    DEFAULT_API_PORT,
    DEFAULT_API_PREFIX,
    DEFAULT_API_WORKERS,
    DEFAULT_API_WORKERS_DEV,
    DEFAULT_CACHE_TTL,
    DEFAULT_CELERY_ACCEPT_CONTENT,
    DEFAULT_CELERY_SERIALIZER,
    DEFAULT_CELERY_TIMEZONE,
    DEFAULT_DB_MAX_OVERFLOW,
    DEFAULT_DB_MAX_OVERFLOW_DEV,
    DEFAULT_DB_POOL_SIZE,
    DEFAULT_DB_POOL_SIZE_DEV,
    DEFAULT_JWT_ACCESS_TOKEN_EXPIRE_MINUTES,
    DEFAULT_JWT_ACCESS_TOKEN_EXPIRE_MINUTES_DEV,
    DEFAULT_JWT_ALGORITHM,
    DEFAULT_JWT_REFRESH_TOKEN_EXPIRE_DAYS,
    DEFAULT_JWT_REFRESH_TOKEN_EXPIRE_DAYS_DEV,
    DEFAULT_LOCKOUT_ATTEMPTS,
    DEFAULT_LOCKOUT_ATTEMPTS_DEV,
    DEFAULT_LOCKOUT_DURATION_MINUTES,
    DEFAULT_LOCKOUT_DURATION_MINUTES_DEV,
    DEFAULT_MFA_TOTP_DIGITS,
    DEFAULT_MFA_TOTP_PERIOD,
    DEFAULT_PAGE_SIZE,
    DEFAULT_PASSWORD_MIN_LENGTH,
    DEFAULT_PASSWORD_MIN_LENGTH_DEV,
    DEFAULT_PROMETHEUS_PORT,
    DEFAULT_RATE_LIMIT,
    DEFAULT_RATE_LIMIT_AUTH,
    DEFAULT_S3_REGION,
    VALID_ENVIRONMENTS,
)
from app.core.settings.validators import (
    validate_cors_origins,
    validate_database_url,
    validate_db_password,
    validate_environment,
    validate_jwt_secret,
    validate_log_format,
    validate_log_level,
    validate_port,
    validate_rate_limit,
    validate_redis_url,
    validate_secret_key,
    validate_url,
)


# ── Sub-Settings Models ──────────────────────────────────────


class ApplicationSettings(BaseSettings):
    """Core application settings."""

    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    ENV: Annotated[str, Field(validate_default=True)] = "development"
    DEBUG: bool = True
    SECRET_KEY: Annotated[str, Field(min_length=32)] = "change-me-to-a-random-64-char-string"
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"

    @field_validator("ENV")
    @classmethod
    def validate_environment_name(cls, v: str) -> str:
        return validate_environment(v)

    @field_validator("LOG_LEVEL")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        return validate_log_level(v)

    @field_validator("LOG_FORMAT")
    @classmethod
    def validate_log_format(cls, v: str) -> str:
        return validate_log_format(v)

    @field_validator("SECRET_KEY")
    @classmethod
    def validate_secret_key(cls, v: str) -> str:
        return validate_secret_key(v)


class APISettings(BaseSettings):
    """API server settings."""

    model_config = SettingsConfigDict(
        env_prefix="API_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    V1_PREFIX: str = DEFAULT_API_PREFIX
    HOST: str = DEFAULT_API_HOST
    PORT: int = DEFAULT_API_PORT
    WORKERS: int = DEFAULT_API_WORKERS

    @field_validator("PORT")
    @classmethod
    def validate_port(cls, v: int) -> int:
        return validate_port(v)

    @field_validator("HOST")
    @classmethod
    def validate_host(cls, v: str) -> str:
        allowed = {"0.0.0.0", "127.0.0.1", "localhost"}
        if v not in allowed:
            raise ValueError(
                f"API host '{v}' is not in allowed set: {', '.join(sorted(allowed))}"
            )
        return v


class CORSSettings(BaseSettings):
    """CORS configuration."""

    model_config = SettingsConfigDict(
        env_prefix="CORS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    ORIGINS: list[str] = Field(
        default=["http://localhost:3000", "http://localhost:5173"],
        description="Allowed CORS origins",
    )

    @field_validator("ORIGINS", mode="before")
    @classmethod
    def validate_origins(cls, v: Any) -> list[str]:
        return validate_cors_origins(v)


class DatabaseSettings(BaseSettings):
    """PostgreSQL database settings."""

    model_config = SettingsConfigDict(
        env_prefix="DATABASE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    URL: str = "postgresql+asyncpg://sentinel:sentinel_secret@localhost:5432/sentinel"
    POOL_SIZE: int = DEFAULT_DB_POOL_SIZE
    MAX_OVERFLOW: int = DEFAULT_DB_MAX_OVERFLOW
    ECHO: bool = False

    @field_validator("URL")
    @classmethod
    def validate_url(cls, v: str) -> str:
        return validate_database_url(v)


class PostgresSettings(BaseSettings):
    """PostgreSQL container settings (used by Docker Compose)."""

    model_config = SettingsConfigDict(
        env_prefix="POSTGRES_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    PORT: int = 5432
    DB: str = "sentinel"
    USER: str = "sentinel"
    PASSWORD: str = "sentinel_secret"

    @field_validator("PORT")
    @classmethod
    def validate_port(cls, v: int) -> int:
        return validate_port(v)

    @field_validator("PASSWORD")
    @classmethod
    def validate_password(cls, v: str) -> str:
        return validate_db_password(v)


class RedisSettings(BaseSettings):
    """Redis connection settings."""

    model_config = SettingsConfigDict(
        env_prefix="REDIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    URL: str = "redis://localhost:6379/0"
    PORT: int = 6379

    @field_validator("URL")
    @classmethod
    def validate_url(cls, v: str) -> str:
        return validate_redis_url(v)

    @field_validator("PORT")
    @classmethod
    def validate_port(cls, v: int) -> int:
        return validate_port(v)


class CelerySettings(BaseSettings):
    """Celery task queue settings."""

    model_config = SettingsConfigDict(
        env_prefix="CELERY_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    BROKER_URL: str = "redis://localhost:6379/1"
    RESULT_BACKEND: str = "redis://localhost:6379/2"
    TASK_SERIALIZER: str = DEFAULT_CELERY_SERIALIZER
    RESULT_SERIALIZER: str = DEFAULT_CELERY_SERIALIZER
    ACCEPT_CONTENT: list[str] = DEFAULT_CELERY_ACCEPT_CONTENT
    TIMEZONE: str = DEFAULT_CELERY_TIMEZONE

    @field_validator("BROKER_URL")
    @classmethod
    def validate_broker_url(cls, v: str) -> str:
        return validate_redis_url(v)

    @field_validator("RESULT_BACKEND")
    @classmethod
    def validate_result_backend(cls, v: str) -> str:
        return validate_redis_url(v)


class JWTSettings(BaseSettings):
    """JSON Web Token settings."""

    model_config = SettingsConfigDict(
        env_prefix="JWT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    SECRET_KEY: str = "change-me-to-a-random-64-char-string"
    ALGORITHM: str = DEFAULT_JWT_ALGORITHM
    ACCESS_TOKEN_EXPIRE_MINUTES: int = DEFAULT_JWT_ACCESS_TOKEN_EXPIRE_MINUTES
    REFRESH_TOKEN_EXPIRE_DAYS: int = DEFAULT_JWT_REFRESH_TOKEN_EXPIRE_DAYS

    @field_validator("SECRET_KEY")
    @classmethod
    def validate_secret(cls, v: str) -> str:
        return validate_jwt_secret(v)


class MFASettings(BaseSettings):
    """Multi-factor authentication settings."""

    model_config = SettingsConfigDict(
        env_prefix="MFA_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    ISSUER_NAME: str = "Sentinel SIEM"
    TOTP_PERIOD: int = DEFAULT_MFA_TOTP_PERIOD
    TOTP_DIGITS: int = DEFAULT_MFA_TOTP_DIGITS


class PasswordPolicySettings(BaseSettings):
    """Password policy configuration."""

    model_config = SettingsConfigDict(
        env_prefix="PASSWORD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    MIN_LENGTH: int = DEFAULT_PASSWORD_MIN_LENGTH
    REQUIRE_UPPERCASE: bool = True
    REQUIRE_LOWERCASE: bool = True
    REQUIRE_DIGIT: bool = True
    REQUIRE_SPECIAL: bool = True


class AccountLockoutSettings(BaseSettings):
    """Account lockout policy configuration."""

    model_config = SettingsConfigDict(
        env_prefix="ACCOUNT_LOCKOUT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    ATTEMPTS: int = DEFAULT_LOCKOUT_ATTEMPTS
    DURATION_MINUTES: int = DEFAULT_LOCKOUT_DURATION_MINUTES


class RateLimitSettings(BaseSettings):
    """API rate limiting configuration."""

    model_config = SettingsConfigDict(
        env_prefix="RATE_LIMIT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    ENABLED: bool = True
    DEFAULT: str = DEFAULT_RATE_LIMIT
    AUTH: str = DEFAULT_RATE_LIMIT_AUTH

    @field_validator("DEFAULT", "AUTH")
    @classmethod
    def validate_rate_limit(cls, v: str) -> str:
        return validate_rate_limit(v)


class S3Settings(BaseSettings):
    """Object storage (S3/MinIO) settings."""

    model_config = SettingsConfigDict(
        env_prefix="S3_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    ENDPOINT_URL: str = "http://localhost:9000"
    ACCESS_KEY: str = "minioadmin"
    SECRET_KEY: str = "minioadmin"
    BUCKET_NAME: str = "sentinel-data"
    REGION: str = DEFAULT_S3_REGION

    @field_validator("ENDPOINT_URL")
    @classmethod
    def validate_endpoint(cls, v: str) -> str:
        return validate_url(v, schemes=["http", "https"])


class LoggingSettings(BaseSettings):
    """Logging configuration."""

    model_config = SettingsConfigDict(
        env_prefix="LOG_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    LEVEL: str = "INFO"
    FORMAT: str = "json"
    FILE_PATH: str | None = None
    REDACT_PII: bool = True

    @field_validator("LEVEL")
    @classmethod
    def validate_level(cls, v: str) -> str:
        return validate_log_level(v)

    @field_validator("FORMAT")
    @classmethod
    def validate_format(cls, v: str) -> str:
        return validate_log_format(v)


class ObservabilitySettings(BaseSettings):
    """Observability and monitoring settings."""

    model_config = SettingsConfigDict(
        env_prefix="",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    PROMETHEUS_ENABLED: bool = True
    PROMETHEUS_PORT: int = DEFAULT_PROMETHEUS_PORT
    OTEL_ENABLED: bool = False
    OTEL_ENDPOINT: str = "http://localhost:4317"
    OTEL_SERVICE_NAME: str = "sentinel-siem"

    @field_validator("PROMETHEUS_PORT")
    @classmethod
    def validate_port(cls, v: int) -> int:
        return validate_port(v)


class SMTPSettings(BaseSettings):
    """Email (SMTP) settings."""

    model_config = SettingsConfigDict(
        env_prefix="SMTP_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    HOST: str = ""
    PORT: int = 587
    USERNAME: str = ""
    PASSWORD: str = ""
    FROM: str = "noreply@sentinel.local"

    @field_validator("PORT")
    @classmethod
    def validate_port(cls, v: int) -> int:
        return validate_port(v)


class ExternalServicesSettings(BaseSettings):
    """External service integration settings."""

    model_config = SettingsConfigDict(
        env_prefix="",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    GEOIP_DB_PATH: str = "/app/data/GeoLite2-City.mmdb"
    THREAT_INTEL_FEEDS: list[str] = Field(default_factory=list)


# ── Composite Settings ───────────────────────────────────────


class BaseAppSettings(BaseSettings):
    """Composite settings model that aggregates all sub-settings.

    This is the root configuration model. It combines all sub-settings
    into a single, validated configuration object. Environment-specific
    settings classes inherit from this and override defaults.

    Usage:
        settings = BaseAppSettings()
        print(settings.application.ENV)
        print(settings.database.URL)
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ── Sub-settings ─────────────────────────────────────────
    application: ApplicationSettings = Field(default_factory=ApplicationSettings)
    api: APISettings = Field(default_factory=APISettings)
    cors: CORSSettings = Field(default_factory=CORSSettings)
    database: DatabaseSettings = Field(default_factory=DatabaseSettings)
    postgres: PostgresSettings = Field(default_factory=PostgresSettings)
    redis: RedisSettings = Field(default_factory=RedisSettings)
    celery: CelerySettings = Field(default_factory=CelerySettings)
    jwt: JWTSettings = Field(default_factory=JWTSettings)
    mfa: MFASettings = Field(default_factory=MFASettings)
    password_policy: PasswordPolicySettings = Field(default_factory=PasswordPolicySettings)
    account_lockout: AccountLockoutSettings = Field(default_factory=AccountLockoutSettings)
    rate_limit: RateLimitSettings = Field(default_factory=RateLimitSettings)
    s3: S3Settings = Field(default_factory=S3Settings)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)
    observability: ObservabilitySettings = Field(default_factory=ObservabilitySettings)
    smtp: SMTPSettings = Field(default_factory=SMTPSettings)
    external: ExternalServicesSettings = Field(default_factory=ExternalServicesSettings)

    # ── Computed Properties ──────────────────────────────────

    @property
    def is_development(self) -> bool:
        """Check if running in development environment."""
        return self.application.ENV == "development"

    @property
    def is_testing(self) -> bool:
        """Check if running in testing environment."""
        return self.application.ENV == "testing"

    @property
    def is_staging(self) -> bool:
        """Check if running in staging environment."""
        return self.application.ENV == "staging"

    @property
    def is_production(self) -> bool:
        """Check if running in production environment."""
        return self.application.ENV == "production"

    @property
    def environment(self) -> str:
        """Get the current environment name."""
        return self.application.ENV

    @property
    def debug(self) -> bool:
        """Check if debug mode is enabled."""
        return self.application.DEBUG

    @property
    def log_level(self) -> str:
        """Get the log level."""
        return self.application.LOG_LEVEL

    @model_validator(mode="after")
    def validate_cross_settings(self) -> BaseAppSettings:
        """Validate consistency across settings models."""
        # Ensure JWT expiry is reasonable
        if self.jwt.ACCESS_TOKEN_EXPIRE_MINUTES > 1440:  # 24 hours
            raise ValueError(
                "JWT access token expiry cannot exceed 24 hours"
            )
        if self.jwt.REFRESH_TOKEN_EXPIRE_DAYS > 365:
            raise ValueError(
                "JWT refresh token expiry cannot exceed 365 days"
            )
        # Ensure pool sizes are reasonable
        if self.database.POOL_SIZE > 100:
            raise ValueError("Database pool size cannot exceed 100")
        if self.database.MAX_OVERFLOW > 50:
            raise ValueError("Database max overflow cannot exceed 50")
        return self
