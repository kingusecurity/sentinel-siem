#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────
# Sentinel SIEM — Clean Environment
# Removes all Docker containers, volumes, networks, and images
# related to this project, plus local build artifacts.
# ──────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

echo "Sentinel SIEM — Environment Cleanup"
echo "====================================="
echo ""

# Stop and remove containers, volumes, networks
echo "Stopping Docker containers..."
cd "$PROJECT_ROOT"
docker compose --profile dev down -v --remove-orphans 2>/dev/null || true

# Remove project-specific dangling images
echo "Cleaning Docker images..."
docker image prune -f --filter "label=com.sentinel-siem" 2>/dev/null || true

# Remove build artifacts
echo "Cleaning build artifacts..."
cd "$PROJECT_ROOT"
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

echo ""
echo "Environment cleanup complete!"
