# ──────────────────────────────────────────────────────────────
# Sentinel SIEM — Development Makefile
# ──────────────────────────────────────────────────────────────

.PHONY: help up down restart logs lint test format clean shell backend frontend \
        setup dev dev-backend dev-frontend dev-docker \
        test-unit test-integration test-e2e test-cov test-frontend \
        lint-fix format-check typecheck security \
        db-migrate db-revision db-downgrade db-seed \
        docker-build docker-up docker-down docker-logs docker-ps \
        reset-db clean-env openapi install-hooks

# Default target
.DEFAULT_GOAL := help

# Docker Compose file
COMPOSE := docker compose
COMPOSE_FILE := docker-compose.yml

# ── Help ──────────────────────────────────────────────────────

help: ## Show this help message
	@echo "Sentinel SIEM — Development Commands"
	@echo "====================================="
	@echo ""
	@echo "  make up              Start all services"
	@echo "  make down            Stop all services"
	@echo "  make restart         Restart all services"
	@echo "  make logs            Tail all service logs"
	@echo "  make shell           Open a shell in the backend container"
	@echo ""
	@echo "  make backend         Start only the backend service"
	@echo "  make frontend        Start only the frontend service"
	@echo "  make pgadmin         Start pgAdmin (database UI)"
	@echo ""
	@echo "  make lint            Run all linters"
	@echo "  make test            Run all tests"
	@echo "  make format          Format all code"
	@echo "  make clean           Remove build artifacts"
	@echo ""
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

# ── Docker Lifecycle ──────────────────────────────────────────

up: ## Start all development services
	$(COMPOSE) --profile dev up -d --build
	@echo ""
	@echo "Services started:"
	@echo "  Backend:   http://localhost:$${API_PORT:-8000}"
	@echo "  Frontend:  http://localhost:$${VITE_PORT:-3000}"
	@echo "  PostgreSQL: localhost:$${POSTGRES_PORT:-5432}"
	@echo "  Redis:     localhost:$${REDIS_PORT:-6379}"
	@echo "  pgAdmin:   http://localhost:$${PGADMIN_PORT:-5050}"
	@echo ""

down: ## Stop all services
	$(COMPOSE) --profile dev down

restart: ## Restart all services
	$(COMPOSE) --profile dev restart

logs: ## Tail all service logs
	$(COMPOSE) --profile dev logs -f --tail=100

# ── Individual Services ───────────────────────────────────────

backend: ## Start only the backend service
	$(COMPOSE) up -d backend

frontend: ## Start only the frontend service
	$(COMPOSE) up -d frontend

pgadmin: ## Start pgAdmin (database admin UI)
	$(COMPOSE) --profile dev up -d pgadmin

# ── Shell Access ──────────────────────────────────────────────

shell: ## Open a bash shell in the backend container
	$(COMPOSE) exec backend bash

shell-postgres: ## Open a psql shell in the PostgreSQL container
	$(COMPOSE) exec postgres psql -U $${POSTGRES_USER:-sentinel} -d $${POSTGRES_DB:-sentinel}

# ── Code Quality ──────────────────────────────────────────────

lint: ## Run all linters (backend + frontend)
	cd backend && uv run ruff check app/ tests/
	cd frontend && pnpm lint

lint-fix: ## Run linters with auto-fix
	cd backend && uv run ruff check --fix app/ tests/
	cd frontend && pnpm lint:fix

format: ## Format all code
	cd backend && uv run ruff format app/ tests/
	cd frontend && pnpm format

format-check: ## Check code formatting without modifying
	cd backend && uv run ruff format --check app/ tests/
	cd frontend && pnpm format:check

typecheck: ## Run type checking
	cd backend && uv run mypy app/
	cd frontend && pnpm typecheck

security: ## Run security scans
	cd backend && uv run bandit -r app/ -ll
	gitleaks detect --source . --verbose

# ── Testing ───────────────────────────────────────────────────

test: ## Run all backend tests
	cd backend && uv run pytest

test-unit: ## Run unit tests only
	cd backend && uv run pytest tests/unit/ -v

test-integration: ## Run integration tests only
	cd backend && uv run pytest tests/integration/ -v

test-e2e: ## Run end-to-end tests only
	cd backend && uv run pytest tests/e2e/ -v

test-cov: ## Run tests with coverage report
	cd backend && uv run pytest --cov=app --cov-report=html --cov-report=term-missing

test-frontend: ## Run frontend tests
	cd frontend && pnpm test

# ── Database ──────────────────────────────────────────────────

db-migrate: ## Run database migrations
	cd backend && uv run alembic upgrade head

db-revision: ## Create new migration (usage: make db-revision MSG="add users table")
	cd backend && uv run alembic revision --autogenerate -m "$(MSG)"

db-downgrade: ## Downgrade database by one revision
	cd backend && uv run alembic downgrade -1

db-seed: ## Seed development data
	cd backend && uv run python scripts/seed_data.py

reset-db: ## Reset database (drop + recreate + migrate + seed)
	@echo "Resetting database..."
	$(COMPOSE) exec postgres psql -U $${POSTGRES_USER:-sentinel} -d postgres -c "DROP DATABASE IF EXISTS $${POSTGRES_DB:-sentinel};"
	$(COMPOSE) exec postgres psql -U $${POSTGRES_USER:-sentinel} -d postgres -c "CREATE DATABASE $${POSTGRES_DB:-sentinel};"
	cd backend && uv run alembic upgrade head
	cd backend && uv run python scripts/seed_data.py
	@echo "Database reset complete!"

# ── Docker Build ──────────────────────────────────────────────

docker-build: ## Build all Docker images
	$(COMPOSE) build

docker-up: ## Start all services (alias for make up)
	$(COMPOSE) up -d

docker-down: ## Stop all services (alias for make down)
	$(COMPOSE) down

docker-logs: ## Tail service logs (alias for make logs)
	$(COMPOSE) logs -f

docker-ps: ## Show running services
	$(COMPOSE) ps

# ── Setup ─────────────────────────────────────────────────────

setup: ## Install all dependencies and setup development environment
	@echo "Setting up backend..."
	cd backend && uv sync --dev
	@echo "Setting up frontend..."
	cd frontend && pnpm install
	@echo "Creating .env from example..."
	@test -f .env || cp .env.development .env
	@test -f frontend/.env || cp frontend/.env.example frontend/.env 2>/dev/null || true
	@echo "Setup complete!"

dev: ## Start all development services (local, no Docker)
	@echo "Starting development servers..."
	@make -j2 dev-backend dev-frontend

dev-backend: ## Start backend development server (local)
	cd backend && uv run uvicorn app:main --factory --reload --host 0.0.0.0 --port 8000

dev-frontend: ## Start frontend development server (local)
	cd frontend && pnpm dev

dev-docker: ## Start infrastructure services via Docker (postgres, redis)
	$(COMPOSE) up -d postgres redis

# ── Utilities ─────────────────────────────────────────────────

clean: ## Remove build artifacts and caches
	@echo "Cleaning build artifacts..."
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .pytest_cache -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .mypy_cache -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .ruff_cache -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name htmlcov -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
	find . -type f -name "*.pyo" -delete 2>/dev/null || true
	rm -rf backend/dist backend/build backend/*.egg-info
	rm -rf frontend/dist frontend/node_modules/.cache
	rm -rf .pytest_cache htmlcov coverage.xml .coverage
	@echo "Clean complete!"

clean-env: ## Remove all Docker containers, volumes, and networks
	@echo "Cleaning Docker environment..."
	$(COMPOSE) --profile dev down -v --remove-orphans
	docker system prune -f --volumes --filter "label=com.sentinel-siem"
	@echo "Environment cleaned!"

openapi: ## Generate OpenAPI specification
	cd backend && uv run python scripts/generate_openapi.py

install-hooks: ## Install pre-commit hooks
	pre-commit install
	pre-commit install --hook-type commit-msg
