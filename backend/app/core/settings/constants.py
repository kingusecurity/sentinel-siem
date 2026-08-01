"""Application constants for Sentinel SIEM.

These constants define default values, limits, and constraints used
throughout the configuration system and application. They are NOT
configurable via environment variables — they represent hard limits
and safe defaults.

Design rationale:
- Centralizes magic numbers in one location
- Provides documentation for why each value exists
- Makes it easy to audit security-related defaults
- Enables type-safe access to configuration boundaries
"""

from __future__ import annotations

from pathlib import Path
from typing import Final

# ── Application ──────────────────────────────────────────────

APP_NAME: Final[str] = "Sentinel SIEM"
APP_VERSION: Final[str] = "0.1.0"
APP_DESCRIPTION: Final[str] = (
    "Enterprise Security Information and Event Management Platform"
)
APP_VENDOR: Final[str] = "Sentinel SIEM Team"
APP_LICENSE: Final[str] = "Proprietary"
APP_REPOSITORY: Final[str] = "https://github.com/sentinel-siem/sentinel-siem"

# ── Supported Environments ───────────────────────────────────

VALID_ENVIRONMENTS: Final[list[str]] = [
    "development",
    "testing",
    "staging",
    "production",
]

DEFAULT_ENVIRONMENT: Final[str] = "development"

# ── Ports ────────────────────────────────────────────────────

DEFAULT_API_PORT: Final[int] = 8000
DEFAULT_API_HOST: Final[str] = "0.0.0.0"
DEFAULT_POSTGRES_PORT: Final[int] = 5432
DEFAULT_REDIS_PORT: Final[int] = 6379
DEFAULT_PROMETHEUS_PORT: Final[int] = 9090
DEFAULT_OTEL_PORT: Final[int] = 4317
DEFAULT_PGADMIN_PORT: Final[int] = 5050

# ── API ──────────────────────────────────────────────────────

DEFAULT_API_PREFIX: Final[str] = "/api/v1"
DEFAULT_API_WORKERS: Final[int] = 4
DEFAULT_API_WORKERS_DEV: Final[int] = 1

# ── Database ─────────────────────────────────────────────────

DEFAULT_DB_POOL_SIZE: Final[int] = 20
DEFAULT_DB_MAX_OVERFLOW: Final[int] = 10
DEFAULT_DB_POOL_SIZE_DEV: Final[int] = 5
DEFAULT_DB_MAX_OVERFLOW_DEV: Final[int] = 5

# ── Timeouts (seconds) ──────────────────────────────────────

DEFAULT_HTTP_TIMEOUT: Final[int] = 30
DEFAULT_DB_CONNECT_TIMEOUT: Final[int] = 10
DEFAULT_DB_COMMAND_TIMEOUT: Final[int] = 30
DEFAULT_REDIS_TIMEOUT: Final[int] = 5
DEFAULT_CELERY_TASK_TIMEOUT: Final[int] = 300
DEFAULT_SHUTDOWN_TIMEOUT: Final[int] = 30

# ── Retry Limits ─────────────────────────────────────────────

DEFAULT_MAX_RETRIES: Final[int] = 3
DEFAULT_RETRY_DELAY: Final[float] = 1.0
DEFAULT_RETRY_BACKOFF: Final[float] = 2.0

# ── Pagination ───────────────────────────────────────────────

DEFAULT_PAGE_SIZE: Final[int] = 20
MAX_PAGE_SIZE: Final[int] = 100
DEFAULT_PAGE_SIZE_DEV: Final[int] = 50

# ── Cache TTL (seconds) ─────────────────────────────────────

DEFAULT_CACHE_TTL: Final[int] = 300  # 5 minutes
DEFAULT_CACHE_TTL_SHORT: Final[int] = 60  # 1 minute
DEFAULT_CACHE_TTL_LONG: Final[int] = 3600  # 1 hour

# ── Rate Limiting ────────────────────────────────────────────

DEFAULT_RATE_LIMIT: Final[str] = "100/minute"
DEFAULT_RATE_LIMIT_AUTH: Final[str] = "10/minute"

# ── Security ─────────────────────────────────────────────────

MIN_SECRET_KEY_LENGTH: Final[int] = 32
MIN_JWT_SECRET_KEY_LENGTH: Final[int] = 32
MIN_DB_PASSWORD_LENGTH: Final[int] = 8

# Password policy defaults
DEFAULT_PASSWORD_MIN_LENGTH: Final[int] = 12
DEFAULT_PASSWORD_MIN_LENGTH_DEV: Final[int] = 8

# Account lockout defaults
DEFAULT_LOCKOUT_ATTEMPTS: Final[int] = 5
DEFAULT_LOCKOUT_ATTEMPTS_DEV: Final[int] = 10
DEFAULT_LOCKOUT_DURATION_MINUTES: Final[int] = 15
DEFAULT_LOCKOUT_DURATION_MINUTES_DEV: Final[int] = 5

# JWT defaults
DEFAULT_JWT_ALGORITHM: Final[str] = "HS256"
DEFAULT_JWT_ACCESS_TOKEN_EXPIRE_MINUTES: Final[int] = 15
DEFAULT_JWT_REFRESH_TOKEN_EXPIRE_DAYS: Final[int] = 7
DEFAULT_JWT_ACCESS_TOKEN_EXPIRE_MINUTES_DEV: Final[int] = 60
DEFAULT_JWT_REFRESH_TOKEN_EXPIRE_DAYS_DEV: Final[int] = 30

# MFA defaults
DEFAULT_MFA_TOTP_PERIOD: Final[int] = 30
DEFAULT_MFA_TOTP_DIGITS: Final[int] = 6

# ── File Size Limits ─────────────────────────────────────────

MAX_UPLOAD_SIZE_MB: Final[int] = 50
MAX_UPLOAD_SIZE_BYTES: Final[int] = MAX_UPLOAD_SIZE_MB * 1024 * 1024
MAX_AVATAR_SIZE_BYTES: Final[int] = 5 * 1024 * 1024  # 5 MB
MAX_REPORT_SIZE_BYTES: Final[int] = 100 * 1024 * 1024  # 100 MB

# ── Celery ───────────────────────────────────────────────────

DEFAULT_CELERY_SERIALIZER: Final[str] = "json"
DEFAULT_CELERY_ACCEPT_CONTENT: Final[list[str]] = ["json"]
DEFAULT_CELERY_TIMEZONE: Final[str] = "UTC"

# ── Logging ──────────────────────────────────────────────────

VALID_LOG_LEVELS: Final[list[str]] = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
VALID_LOG_FORMATS: Final[list[str]] = ["json", "console"]

# ── S3 / Storage ─────────────────────────────────────────────

DEFAULT_S3_REGION: Final[str] = "us-east-1"

# ── Paths ────────────────────────────────────────────────────

BASE_DIR: Final[Path] = Path(__file__).resolve().parent.parent.parent
