#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────
# Sentinel SIEM — Reset Database
# Drops, recreates, migrates, and seeds the development database.
# WARNING: This destroys all data in the development database.
# ──────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

# Load environment variables
if [ -f "$PROJECT_ROOT/.env" ]; then
    set -a
    # shellcheck disable=SC1091
    source "$PROJECT_ROOT/.env"
    set +a
fi

POSTGRES_USER="${POSTGRES_USER:-sentinel}"
POSTGRES_DB="${POSTGRES_DB:-sentinel}"
POSTGRES_HOST="${POSTGRES_HOST:-localhost}"
POSTGRES_PORT="${POSTGRES_PORT:-5432}"

echo "Warning: This will destroy all data in the '$POSTGRES_DB' database."
read -p "Are you sure? (y/N): " -n 1 -r
echo ""

if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    echo "Aborted."
    exit 0
fi

echo "Dropping database '$POSTGRES_DB'..."
docker compose exec -T postgres psql -U "$POSTGRES_USER" -d postgres -c \
    "DROP DATABASE IF EXISTS $POSTGRES_DB;" 2>/dev/null || true

echo "Creating database '$POSTGRES_DB'..."
docker compose exec -T postgres psql -U "$POSTGRES_USER" -d postgres -c \
    "CREATE DATABASE $POSTGRES_DB;" 2>/dev/null

echo "Running migrations..."
cd "$PROJECT_ROOT/backend"
uv run alembic upgrade head

echo "Seeding development data..."
uv run python scripts/seed_data.py 2>/dev/null || echo "No seed script found, skipping."

echo ""
echo "Database reset complete!"
