"""API Documentation Customization for Sentinel SIEM.

Swagger and ReDoc customization.
"""

from __future__ import annotations

from typing import Any


def get_swagger_ui_parameters() -> dict[str, Any]:
    """Get Swagger UI customization parameters.

    Returns:
        Swagger UI parameters.
    """
    return {
        "docExpansion": "none",
        "defaultModelsExpandDepth": 2,
        "defaultModelExpandDepth": 2,
        "filter": True,
        "showExtensions": True,
        "showCommonExtensions": True,
        "persistAuthorization": True,
        "displayRequestDuration": True,
        "syntaxHighlight": {
            "theme": "monokai",
        },
    }


def get_swagger_css_url() -> str:
    """Get custom Swagger CSS URL.

    Returns:
        CSS URL.
    """
    return "https://unpkg.com/swagger-ui-dist@5.10.5/swagger-ui.css"


def get_swagger_js_url() -> str:
    """Get custom Swagger JS URL.

    Returns:
        JS URL.
    """
    return "https://unpkg.com/swagger-ui-dist@5.10.5/swagger-ui-bundle.js"


def get_redoc_url() -> str:
    """Get ReDoc JS URL.

    Returns:
        JS URL.
    """
    return "https://unpkg.com/redoc@2.1.3/bundles/redoc.standalone.js"


def get_custom_swagger_html(
    openapi_url: str,
    title: str = "Sentinel SIEM API",
) -> str:
    """Generate custom Swagger HTML.

    Args:
        openapi_url: OpenAPI schema URL.
        title: Page title.

    Returns:
        Custom HTML for Swagger UI.
    """
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>{title}</title>
        <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5.10.5/swagger-ui.css">
        <style>
            body {{
                margin: 0;
                padding: 0;
            }}
            .swagger-ui .topbar {{
                display: none;
            }}
            .swagger-ui .info {{
                margin: 20px 0;
            }}
            .swagger-ui .info .title {{
                font-size: 2em;
            }}
        </style>
    </head>
    <body>
        <div id="swagger-ui"></div>
        <script src="https://unpkg.com/swagger-ui-dist@5.10.5/swagger-ui-bundle.js"></script>
        <script>
            SwaggerUIBundle({{
                url: "{openapi_url}",
                dom_id: '#swagger-ui',
                deepLinking: true,
                presets: [
                    SwaggerUIBundle.presets.apis,
                    SwaggerUIBundle.SwaggerUIStandalonePreset
                ],
                layout: "StandaloneLayout",
                docExpansion: "none",
                defaultModelsExpandDepth: 2,
                defaultModelExpandDepth: 2,
                filter: true,
                showExtensions: true,
                showCommonExtensions: true,
                persistAuthorization: true,
                displayRequestDuration: true,
            }});
        </script>
    </body>
    </html>
    """


def get_custom_redoc_html(
    openapi_url: str,
    title: str = "Sentinel SIEM API",
) -> str:
    """Generate custom ReDoc HTML.

    Args:
        openapi_url: OpenAPI schema URL.
        title: Page title.

    Returns:
        Custom HTML for ReDoc.
    """
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>{title}</title>
        <link href="https://fonts.googleapis.com/css?family=Montserrat:300,400,700|Roboto:300,400,700" rel="stylesheet">
        <style>
            body {{
                margin: 0;
                padding: 0;
            }}
        </style>
    </head>
    <body>
        <redoc spec-url="{openapi_url}"></redoc>
        <script src="https://unpkg.com/redoc@2.1.3/bundles/redoc.standalone.js"></script>
    </body>
    </html>
    """


def get_api_description() -> str:
    """Get API description for documentation.

    Returns:
        API description markdown.
    """
    return """
# Sentinel SIEM API

Enterprise Security Information and Event Management Platform API.

## Overview

The Sentinel SIEM API provides programmatic access to security assessment,
asset management, vulnerability findings, and reporting capabilities.

## Authentication

All API endpoints require authentication via:
- **JWT Bearer Token**: Include the token in the `Authorization` header
- **API Key**: Include the key in the `X-API-Key` header

## Rate Limiting

API requests are rate-limited to ensure fair usage:
- **Standard**: 100 requests per minute
- **Premium**: 1000 requests per minute

Rate limit headers are included in all responses:
- `X-RateLimit-Limit`: Maximum requests allowed
- `X-RateLimit-Remaining`: Remaining requests
- `X-RateLimit-Reset`: Reset timestamp

## Pagination

List endpoints support pagination:
- **Offset-based**: Use `page` and `page_size` parameters
- **Cursor-based**: Use `cursor` parameter for large datasets

## Error Handling

All errors follow RFC 7807 Problem Details format:
```json
{
    "type": "https://api.sentinel-siem.com/errors/validation",
    "title": "Validation Error",
    "status": 422,
    "detail": "Request validation failed",
    "instance": "/api/v1/assessments",
    "extensions": {
        "errors": [...]
    }
}
```

## Versioning

API version is included in the URL path:
- `/api/v1/` - Current stable version
- `/api/v2/` - Next version (when available)

## Support

- **Documentation**: https://docs.sentinel-siem.com
- **Support**: support@sentinel-siem.com
- **GitHub**: https://github.com/sentinel-siem/sentinel-siem
    """
