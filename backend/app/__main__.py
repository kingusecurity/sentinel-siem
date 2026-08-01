"""Sentinel SIEM Backend — Application Entry Point.

This module provides the CLI entry point for the backend application.
It configures logging, loads settings from environment, and launches
the uvicorn server with the FastAPI application.

Usage:
    python -m app
    python -m app --host 0.0.0.0 --port 8000 --reload
    uvicorn app:create_app --factory
"""

from __future__ import annotations

import argparse
import os
import sys


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments for the application server."""
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="Sentinel SIEM — Backend Server",
    )
    parser.add_argument(
        "--host",
        default=os.getenv("API_HOST", "0.0.0.0"),
        help="Bind address (default: env API_HOST or 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("API_PORT", "8000")),
        help="Port to listen on (default: env API_PORT or 8000)",
    )
    parser.add_argument(
        "--reload",
        action="store_true",
        default=os.getenv("SENTINEL_DEBUG", "false").lower() in ("true", "1", "yes"),
        help="Enable auto-reload on code changes (default: env SENTINEL_DEBUG)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=int(os.getenv("API_WORKERS", "1")),
        help="Number of uvicorn workers (default: env API_WORKERS or 1)",
    )
    parser.add_argument(
        "--log-level",
        default=os.getenv("LOG_LEVEL", "info"),
        help="Uvicorn log level (default: env LOG_LEVEL or info)",
    )
    parser.add_argument(
        "--log-format",
        default=os.getenv("SENTINEL_LOG_FORMAT", "json"),
        choices=["json", "console"],
        help="Log output format (default: env SENTINEL_LOG_FORMAT or json)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """Run the Sentinel SIEM backend server."""
    args = _parse_args(argv)

    from app.core.logging import configure_logging, get_logger

    configure_logging(
        log_level=args.log_level.upper(),
        log_format=args.log_format,
    )

    logger = get_logger(__name__)
    logger.info(
        "server_starting",
        host=args.host,
        port=args.port,
        workers=args.workers,
        reload=args.reload,
        log_level=args.log_level,
        log_format=args.log_format,
    )

    import uvicorn

    uvicorn.run(
        "app:create_app",
        factory=True,
        host=args.host,
        port=args.port,
        reload=args.reload,
        workers=args.workers,
        log_level=args.log_level,
        access_log=True,
    )


if __name__ == "__main__":
    main()
