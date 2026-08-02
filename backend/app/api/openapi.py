"""OpenAPI Customization for Sentinel SIEM.

Custom OpenAPI schema configuration.
"""

from __future__ import annotations

from typing import Any

from app.api.constants import API_TITLE, API_DESCRIPTION, API_VERSION


def get_openapi_config() -> dict[str, Any]:
    """Get OpenAPI configuration.

    Returns:
        OpenAPI configuration dictionary.
    """
    return {
        "title": API_TITLE,
        "description": API_DESCRIPTION,
        "version": API_VERSION,
        "openapi_version": "3.1.0",
        "contact": {
            "name": "Sentinel SIEM Support",
            "url": "https://github.com/sentinel-siem/sentinel-siem",
            "email": "support@sentinel-siem.com",
        },
        "license_info": {
            "name": "MIT License",
            "url": "https://opensource.org/licenses/MIT",
        },
        "servers": [
            {
                "url": "http://localhost:8000",
                "description": "Development server",
            },
            {
                "url": "https://api.sentinel-siem.com",
                "description": "Production server",
            },
        ],
        "tags": [
            {
                "name": "Health",
                "description": "Health check and status endpoints",
            },
            {
                "name": "Assessments",
                "description": "Security assessment management",
            },
            {
                "name": "Assets",
                "description": "Asset inventory management",
            },
            {
                "name": "Findings",
                "description": "Security findings management",
            },
            {
                "name": "Reports",
                "description": "Report generation and management",
            },
            {
                "name": "Plugins",
                "description": "Plugin management",
            },
            {
                "name": "Organizations",
                "description": "Organization management",
            },
            {
                "name": "Users",
                "description": "User management",
            },
        ],
        "security": [
            {"bearerAuth": []},
            {"apiKey": []},
        ],
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT",
                    "description": "JWT Bearer token authentication",
                },
                "apiKey": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-API-Key",
                    "description": "API Key authentication",
                },
            },
            "schemas": {},
            "responses": {
                "ValidationError": {
                    "description": "Validation error",
                    "content": {
                        "application/json": {
                            "schema": {
                                "$ref": "#/components/schemas/ErrorResponse",
                            },
                        },
                    },
                },
                "NotFoundError": {
                    "description": "Resource not found",
                    "content": {
                        "application/json": {
                            "schema": {
                                "$ref": "#/components/schemas/ErrorResponse",
                            },
                        },
                    },
                },
                "UnauthorizedError": {
                    "description": "Unauthorized",
                    "content": {
                        "application/json": {
                            "schema": {
                                "$ref": "#/components/schemas/ErrorResponse",
                            },
                        },
                    },
                },
                " rateLimitError": {
                    "description": "Rate limit exceeded",
                    "content": {
                        "application/json": {
                            "schema": {
                                "$ref": "#/components/schemas/ErrorResponse",
                            },
                        },
                    },
                    "headers": {
                        "X-RateLimit-Limit": {
                            "description": "Rate limit",
                            "schema": {"type": "integer"},
                        },
                        "X-RateLimit-Remaining": {
                            "description": "Remaining requests",
                            "schema": {"type": "integer"},
                        },
                        "X-RateLimit-Reset": {
                            "description": "Reset timestamp",
                            "schema": {"type": "integer"},
                        },
                        "Retry-After": {
                            "description": "Retry after seconds",
                            "schema": {"type": "integer"},
                        },
                    },
                },
            },
        },
    }


def customize_openapi_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Customize the OpenAPI schema.

    Args:
        schema: Generated OpenAPI schema.

    Returns:
        Customized OpenAPI schema.
    """
    config = get_openapi_config()

    # Update schema metadata
    schema["info"].update({
        "title": config["title"],
        "description": config["description"],
        "version": config["version"],
        "contact": config["contact"],
        "license": config["license_info"],
    })

    # Add servers
    schema["servers"] = config["servers"]

    # Add tags
    schema["tags"] = config["tags"]

    # Add security schemes
    if "components" not in schema:
        schema["components"] = {}
    schema["components"]["securitySchemes"] = config["components"]["securitySchemes"]

    # Add global security
    schema["security"] = config["security"]

    # Add standard responses
    if "responses" not in schema["components"]:
        schema["components"]["responses"] = {}
    schema["components"]["responses"].update(config["components"]["responses"])

    return schema
