"""Application Factory for Sentinel SIEM.

Creates and configures FastAPI application instances.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi

from app.api.constants import (
    API_TITLE,
    API_DESCRIPTION,
    API_VERSION,
    API_DOCS_URL,
    API_REDOC_URL,
    API_OPENAPI_URL,
)
from app.api.lifespan import lifespan
from app.api.exceptions import register_exception_handlers
from app.api.versioning import create_version_manager
from app.api.routers.v1.router import api_v1_router
from app.api.middleware import (
    RequestIDMiddleware,
    CorrelationMiddleware,
    LoggingMiddleware,
    TimingMiddleware,
    CompressionMiddleware,
    SecurityHeadersMiddleware,
    TrustedHostMiddleware,
    ExceptionHandlerMiddleware,
)
from app.api.openapi import customize_openapi_schema

logger = logging.getLogger(__name__)


def create_application(
    title: str = API_TITLE,
    description: str = API_DESCRIPTION,
    version: str = API_VERSION,
    docs_url: str | None = API_DOCS_URL,
    redoc_url: str | None = API_REDOC_URL,
    openapi_url: str | None = API_OPENAPI_URL,
    debug: bool = False,
) -> FastAPI:
    """Create and configure a FastAPI application.

    Args:
        title: API title.
        description: API description.
        version: API version.
        docs_url: Swagger UI URL.
        redoc_url: ReDoc URL.
        openapi_url: OpenAPI schema URL.
        debug: Debug mode flag.

    Returns:
        Configured FastAPI application.
    """
    logger.info(f"Creating FastAPI application: {title} v{version}")

    # Create FastAPI app
    app = FastAPI(
        title=title,
        description=description,
        version=version,
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
        debug=debug,
        lifespan=lifespan,
    )

    # Register exception handlers
    register_exception_handlers(app)

    # Add middleware (order matters - last added is first executed)
    _register_middleware(app)

    # Register routers
    _register_routers(app)

    # Customize OpenAPI schema
    _customize_openapi(app)

    logger.info("FastAPI application created successfully")

    return app


def _register_middleware(app: FastAPI) -> None:
    """Register middleware on the application.

    Middleware is executed in reverse order of registration.

    Args:
        app: FastAPI application.
    """
    # Exception handler should be first (outermost)
    app.add_middleware(ExceptionHandlerMiddleware)

    # Security and host validation
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(TrustedHostMiddleware)

    # Compression
    app.add_middleware(CompressionMiddleware)

    # Timing and logging
    app.add_middleware(TimingMiddleware)
    app.add_middleware(LoggingMiddleware)

    # Request identification
    app.add_middleware(CorrelationMiddleware)
    app.add_middleware(RequestIDMiddleware)

    logger.info("Middleware registered")


def _register_routers(app: FastAPI) -> None:
    """Register API routers.

    Uses version manager for extensible version routing.

    Args:
        app: FastAPI application.
    """
    # Create version manager
    version_manager = create_version_manager()

    # Register v1 router
    version_manager.register_version("v1", api_v1_router)

    # Include versioned routers
    main_router = version_manager.get_router()
    app.include_router(main_router)

    logger.info("Routers registered")


def _customize_openapi(app: FastAPI) -> None:
    """Customize OpenAPI schema.

    Args:
        app: FastAPI application.
    """
    def custom_openapi() -> dict[str, Any]:
        if app.openapi_schema:
            return app.openapi_schema

        # Generate base schema
        openapi_schema = get_openapi(
            title=app.title,
            version=app.version,
            description=app.description,
            routes=app.routes,
        )

        # Apply customizations
        openapi_schema = customize_openapi_schema(openapi_schema)

        app.openapi_schema = openapi_schema
        return app.openapi_schema

    app.openapi = custom_openapi

    logger.info("OpenAPI customized")
