#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────
# Sentinel SIEM — Start Backend Server
# Starts the FastAPI backend with hot-reload for development.
# ──────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_ROOT/backend"

echo "Starting Sentinel SIEM Backend..."
echo "  Host: 0.0.0.0"
echo "  Port: ${API_PORT:-8000}"
echo "  Reload: enabled"
echo ""

exec uv run uvicorn app:main \
    --factory \
    --reload \
    --reload-dir . \
    --host 0.0.0.0 \
    --port "${API_PORT:-8000}" \
    --log-level debug
