"""Root-level test configuration for Sentinel SIEM.

Shared fixtures, hooks, and configurations for all test suites.
This file is loaded by pytest before any test module execution.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Generator
from typing import Any

import pytest

from app.core.logging import reset_logging


@pytest.fixture(autouse=True)
def _reset_logging() -> Generator[None, None, None]:
    """Reset logging configuration before each test."""
    reset_logging()
    yield
    reset_logging()


@pytest.fixture
def anyio_backend() -> str:
    """Use asyncio as the default anyio backend for async tests."""
    return "asyncio"


@pytest.fixture(autouse=True)
def _set_test_env() -> Generator[None, None, None]:
    """Ensure consistent environment variables during tests."""
    env_overrides = {
        "SENTINEL_ENV": "testing",
        "SENTINEL_DEBUG": "true",
        "SENTINEL_SECRET_KEY": "test-secret-key-do-not-use-in-production",
        "JWT_SECRET_KEY": "test-jwt-secret-do-not-use-in-production",
        "DATABASE_URL": "sqlite+aiosqlite:///test.db",
        "REDIS_URL": "redis://localhost:6379/15",
        "LOG_LEVEL": "DEBUG",
        "LOG_FORMAT": "console",
    }

    original_values: dict[str, str | None] = {}
    for key, value in env_overrides.items():
        original_values[key] = os.environ.get(key)
        os.environ[key] = value

    yield

    for key, original_value in original_values.items():
        if original_value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = original_value


@pytest.fixture
def caplog_structured(caplog: pytest.LogCaptureFixture) -> pytest.LogCaptureFixture:
    """Provide structured log capture for assertions."""
    caplog.set_level(logging.DEBUG)
    return caplog
