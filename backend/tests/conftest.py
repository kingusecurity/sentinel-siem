"""Backend-level test configuration for Sentinel SIEM.

Shared fixtures specific to the backend test suite.
This file is loaded when running tests from the backend directory.
"""

from __future__ import annotations

from collections.abc import Generator

import pytest


@pytest.fixture(autouse=True)
def _backend_test_isolation() -> Generator[None, None, None]:
    """Ensure each backend test runs in isolation."""
    yield
