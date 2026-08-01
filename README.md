# Sentinel SIEM

[![CI](https://github.com/sentinel-siem/sentinel-siem/actions/workflows/ci.yml/badge.svg)](https://github.com/sentinel-siem/sentinel-siem/actions/workflows/ci.yml)
[![Security](https://github.com/sentinel-siem/sentinel-siem/actions/workflows/security.yml/badge.svg)](https://github.com/sentinel-siem/sentinel-siem/actions/workflows/security.yml)
[![CodeQL](https://github.com/sentinel-siem/sentinel-siem/actions/workflows/codeql.yml/badge.svg)](https://github.com/sentinel-siem/sentinel-siem/actions/workflows/codeql.yml)
[![License](https://img.shields.io/github/license/sentinel-siem/sentinel-siem)](https://github.com/sentinel-siem/sentinel-siem/blob/main/LICENSE)
[![Python](https://img.shields.io/badge/python-3.14+-blue.svg)](https://www.python.org/downloads/)
[![Node](https://img.shields.io/badge/node-22+-green.svg)](https://nodejs.org/)
[![Coverage](https://img.shields.io/badge/coverage-80%25%2B-brightgreen)](#)

Enterprise-grade Security Information and Event Management (SIEM) platform built with Clean Architecture, FastAPI, React, and modern cybersecurity engineering practices.

## Architecture

Sentinel SIEM follows a **Clean Architecture** pattern with clear separation of concerns:

```
┌─────────────────────────────────────────────────────────┐
│                    Frontend (React)                      │
├─────────────────────────────────────────────────────────┤
│                  API Gateway (FastAPI)                   │
├─────────────────────────────────────────────────────────┤
│               Application Layer (Use Cases)             │
├─────────────────────────────────────────────────────────┤
│                 Domain Layer (Entities)                  │
├─────────────────────────────────────────────────────────┤
│             Infrastructure Layer (Adapters)             │
└─────────────────────────────────────────────────────────┘
```

## Tech Stack

| Layer | Technology |
|-------|-----------|
| **Backend** | Python 3.14, FastAPI, SQLAlchemy 2.x, Pydantic v2 |
| **Frontend** | React 18, TypeScript, Vite, Tailwind CSS |
| **Database** | PostgreSQL 16, Redis 7 |
| **Queue** | Celery with Redis broker |
| **Containerization** | Docker, Docker Compose |
| **CI/CD** | GitHub Actions, CodeQL, Dependabot |

## Quick Start

### Prerequisites

- Python 3.14+
- Node.js 22+
- Docker & Docker Compose
- uv (Python package manager)
- pnpm (Node package manager)

### Development Setup

```bash
# Clone the repository
git clone https://github.com/sentinel-siem/sentinel-siem.git
cd sentinel-siem

# Setup everything
make setup

# Start all services
make up
```

### Available Commands

```bash
make help              # Show all available commands
make up                # Start all services (Docker)
make down              # Stop all services
make lint              # Run all linters
make test              # Run all tests
make format            # Format all code
make typecheck         # Run type checking
make security          # Run security scans
make docker-build      # Build Docker images
```

## Development

### Backend

```bash
cd backend
uv sync --dev          # Install dependencies
uv run pytest          # Run tests
uv run ruff check .    # Lint
uv run mypy .          # Type check
```

### Frontend

```bash
cd frontend
pnpm install           # Install dependencies
pnpm dev               # Start dev server
pnpm lint              # Lint
pnpm build             # Build for production
```

## Testing

```bash
# Backend tests
make test              # All tests
make test-unit         # Unit tests only
make test-integration  # Integration tests
make test-cov          # With coverage report

# Frontend tests
make test-frontend
```

## Security

- All containers run as non-root users
- Secrets are never committed to the repository
- Automated security scanning via CodeQL, Bandit, and Semgrep
- Dependency auditing with pip-audit and npm audit
- Pre-commit hooks for secret detection (Gitleaks)

See [SECURITY.md](SECURITY.md) for vulnerability reporting.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development guidelines and pull request process.

## License

Proprietary - All rights reserved. See [LICENSE](LICENSE) for details.
