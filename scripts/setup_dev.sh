#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────
# Sentinel SIEM — Development Setup
# Installs dependencies, configures environment, and prepares
# the project for local development.
# ──────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_ROOT"

echo "Sentinel SIEM — Development Setup"
echo "==================================="
echo ""

# Check prerequisites
echo "Checking prerequisites..."

if ! command -v python3 &> /dev/null; then
    echo "Error: Python 3 is required but not found."
    exit 1
fi

if ! command -v node &> /dev/null; then
    echo "Error: Node.js is required but not found."
    exit 1
fi

if ! command -v docker &> /dev/null; then
    echo "Warning: Docker is not installed. Infrastructure services won't be available."
fi

if ! command -v uv &> /dev/null; then
    echo "Installing uv package manager..."
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="$HOME/.local/bin:$PATH"
fi

echo ""

# Setup backend
echo "Setting up backend..."
cd backend
uv sync --dev
cd ..

# Setup frontend
echo "Setting up frontend..."
cd frontend
pnpm install
cd ..

# Create .env files
echo "Configuring environment..."
if [ ! -f .env ]; then
    cp .env.development .env
    echo "  Created .env from .env.development"
else
    echo "  .env already exists, skipping."
fi

if [ ! -f frontend/.env ]; then
    cat > frontend/.env << 'EOF'
VITE_API_BASE_URL=http://localhost:8000
VITE_WS_BASE_URL=ws://localhost:8000
VITE_APP_TITLE=Sentinel SIEM
VITE_APP_NAME=Sentinel SIEM
VITE_ENVIRONMENT=development
EOF
    echo "  Created frontend/.env"
else
    echo "  frontend/.env already exists, skipping."
fi

# Install pre-commit hooks
echo "Installing pre-commit hooks..."
if command -v pre-commit &> /dev/null; then
    pre-commit install
    pre-commit install --hook-type commit-msg
else
    echo "  Warning: pre-commit not found. Install with: pip install pre-commit"
fi

echo ""
echo "Setup complete!"
echo ""
echo "Next steps:"
echo "  1. Start infrastructure:  make dev-docker"
echo "  2. Start development:     make dev"
echo "  3. Or use Docker:         make up"
echo ""
echo "Available commands:"
echo "  make help    Show all available commands"
