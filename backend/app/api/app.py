"""FastAPI Application for Sentinel SIEM.

Main application instance and configuration.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.factory import create_application
from app.api.constants import CORS_ALLOW_ORIGINS, CORS_ALLOW_METHODS, CORS_ALLOW_HEADERS

logger = logging.getLogger(__name__)


def get_application() -> FastAPI:
    """Get the FastAPI application.

    Creates and configures the FastAPI application with all
    middleware, routes, and exception handlers.

    Returns:
        Configured FastAPI application.
    """
    app = create_application()

    # Add CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=CORS_ALLOW_ORIGINS,
        allow_credentials=True,
        allow_methods=CORS_ALLOW_METHODS,
        allow_headers=CORS_ALLOW_HEADERS,
    )

    return app


# Application instance
application = get_application()
