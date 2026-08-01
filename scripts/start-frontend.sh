#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────
# Sentinel SIEM — Start Frontend Server
# Starts the Vite dev server with hot-reload for development.
# ──────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_ROOT/frontend"

echo "Starting Sentinel SIEM Frontend..."
echo "  Port: ${VITE_PORT:-3000}"
echo "  HMR: enabled"
echo ""

exec pnpm dev --host 0.0.0.0 --port "${VITE_PORT:-3000}"
