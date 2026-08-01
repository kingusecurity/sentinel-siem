# Sentinel SIEM - Backend

Clean Architecture backend for the Sentinel SIEM (Security Information and Event Management) platform.

## Architecture

This project follows **Clean Architecture** principles with the following layers:

- **Domain** (`app/domain/`) — Core business entities, value objects, domain services, events, repository interfaces, and domain exceptions.
- **Application** (`app/application/`) — Use cases, DTOs, port interfaces, commands, queries, and handlers.
- **Infrastructure** (`app/infrastructure/`) — Concrete implementations of repository interfaces, database access, messaging, logging, config, security, workers, external service clients, and adapters.
- **API** (`app/api/`) — HTTP request handling via FastAPI, including routers, middleware, dependencies, and request/response schemas.
- **Core** (`app/core/`) — Shared utilities, common helpers, and shared kernel types.

## Project Structure

```
backend/
├── app/                    # Main application package
│   ├── domain/             # Domain layer (business logic)
│   ├── application/        # Application layer (use cases)
│   ├── infrastructure/     # Infrastructure layer (technical implementations)
│   ├── api/                # API layer (HTTP interfaces)
│   ├── core/               # Core utilities and shared code
│   ├── plugins/            # Extensible plugin system
│   └── reports/            # Report generation and export
├── tests/                  # Test suite (unit, integration, e2e)
├── alembic/                # Database migrations
├── pyproject.toml          # Project configuration and dependencies
├── alembic.ini             # Alembic migration configuration
└── .python-version         # Python version specification
```

## Getting Started

```bash
# Install dependencies
pip install -e ".[dev]"

# Run the development server
uvicorn app.main:app --reload

# Run tests
pytest

# Run database migrations
alembic upgrade head
```

## Tech Stack

- **Python 3.11+**
- **FastAPI** — Web framework
- **SQLAlchemy** — ORM
- **Alembic** — Database migrations
- **Pydantic** — Data validation
- **Redis** — Caching and message broker
- **Celery** — Background task processing
- **pytest** — Testing framework
