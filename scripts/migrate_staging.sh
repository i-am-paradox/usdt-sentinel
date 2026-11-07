#!/usr/bin/env bash
# ==============================================================================
# USDT Guardian Pro — Staging Database Migration Script
# Applies all outstanding Alembic schema migrations transactional DDL.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_ROOT"

echo "==> [MIGRATE] Checking database connectivity..."
if [ -z "${DATABASE_URL:-}" ]; then
  echo "[-] ERROR: DATABASE_URL environment variable is required."
  exit 1
fi

echo "==> [MIGRATE] Running Alembic upgrade head..."
uv run alembic upgrade head

echo "==> [MIGRATE] Verifying migration head status..."
uv run alembic current

echo "==> [MIGRATE] Database migration successfully completed."
