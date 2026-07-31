# ──────────────────────────────────────────────────────────────
# Sentinel SIEM — Development Makefile
# ──────────────────────────────────────────────────────────────

.PHONY: help setup dev dev-backend dev-frontend test test-unit test-integration test-e2e test-cov lint format typecheck security db-migrate db-revision db-seed docker-build docker-up docker-down docker-logs clean openapi

# Default target
.DEFAULT_GOAL := help

# ── Help ──────────────────────────────────────────────────────

help: ## Show this help message
	@echo "Sentinel SIEM — Development Commands"
	@echo "====================================="
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

# ── Setup ─────────────────────────────────────────────────────

setup: ## Install all dependencies and setup development environment
	@echo "Setting up backend..."
	cd backend && uv sync --dev
	@echo "Setting up frontend..."
	cd frontend && pnpm install
	@echo "Creating .env from example..."
	@test -f .env || cp .env.example .env
	@echo "Setup complete!"

# ── Development ───────────────────────────────────────────────

dev: ## Start all development services
	@echo "Starting development servers..."
	@make -j2 dev-backend dev-frontend

dev-backend: ## Start backend development server
	cd backend && uv run uvicorn sentinel.inbound.api.app:create_app --factory --reload --host 0.0.0.0 --port 8000

dev-frontend: ## Start frontend development server
	cd frontend && pnpm dev

dev-docker: ## Start infrastructure services via Docker
	docker compose -f deployment/compose/docker-compose.yml -f deployment/compose/docker-compose.dev.yml up -d

# ── Testing ───────────────────────────────────────────────────

test: ## Run all tests
	cd backend && uv run pytest

test-unit: ## Run unit tests only
	cd backend && uv run pytest tests/unit/ -v

test-integration: ## Run integration tests only
	cd backend && uv run pytest tests/integration/ -v

test-e2e: ## Run end-to-end tests only
	cd backend && uv run pytest tests/e2e/ -v

test-cov: ## Run tests with coverage report
	cd backend && uv run pytest --cov=sentinel --cov-report=html --cov-report=term-missing

test-frontend: ## Run frontend tests
	cd frontend && pnpm test

# ── Code Quality ──────────────────────────────────────────────

lint: ## Run all linters
	cd backend && uv run ruff check src/ tests/
	cd frontend && pnpm lint

lint-fix: ## Run linters with auto-fix
	cd backend && uv run ruff check --fix src/ tests/
	cd frontend && pnpm lint:fix

format: ## Format all code
	cd backend && uv run ruff format src/ tests/
	cd frontend && pnpm format

format-check: ## Check code formatting without modifying
	cd backend && uv run ruff format --check src/ tests/
	cd frontend && pnpm format:check

typecheck: ## Run type checking
	cd backend && uv run mypy src/
	cd frontend && pnpm typecheck

security: ## Run security scans
	cd backend && uv run bandit -r src/ -ll
	gitleaks detect --source . --verbose

# ── Database ──────────────────────────────────────────────────

db-migrate: ## Run database migrations
	cd backend && uv run alembic upgrade head

db-revision: ## Create new migration (usage: make db-revision MSG="add users table")
	cd backend && uv run alembic revision --autogenerate -m "$(MSG)"

db-downgrade: ## Downgrade database by one revision
	cd backend && uv run alembic downgrade -1

db-seed: ## Seed development data
	cd backend && uv run python scripts/seed_data.py

# ── Docker ────────────────────────────────────────────────────

docker-build: ## Build all Docker images
	docker compose -f deployment/compose/docker-compose.yml build

docker-up: ## Start all services
	docker compose -f deployment/compose/docker-compose.yml up -d

docker-down: ## Stop all services
	docker compose -f deployment/compose/docker-compose.yml down

docker-logs: ## Tail service logs
	docker compose -f deployment/compose/docker-compose.yml logs -f

docker-ps: ## Show running services
	docker compose -f deployment/compose/docker-compose.yml ps

# ── Utilities ─────────────────────────────────────────────────

clean: ## Remove build artifacts and caches
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .pytest_cache -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .mypy_cache -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .ruff_cache -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name htmlcov -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
	find . -type f -name "*.pyo" -delete 2>/dev/null || true
	rm -rf backend/dist backend/build backend/*.egg-info
	rm -rf frontend/dist frontend/node_modules/.cache
	@echo "Clean complete!"

openapi: ## Generate OpenAPI specification
	cd backend && uv run python scripts/generate_openapi.py

install-hooks: ## Install pre-commit hooks
	pre-commit install
	pre-commit install --hook-type commit-msg
