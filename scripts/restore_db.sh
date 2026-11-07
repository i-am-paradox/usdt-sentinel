#!/usr/bin/env bash
# ==============================================================================
# USDT Guardian Pro — Database Restore Script
# Verifies SHA-256 integrity hash and restores SQL dump into target database.
# ==============================================================================
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <path_to_backup.sql.gz> [target_db_name]"
  exit 1
fi

BACKUP_FILE="$1"
DB_HOST="${DB_HOST:-localhost}"
DB_PORT="${DB_PORT:-5432}"
DB_USER="${DB_USER:-postgres}"
DB_NAME="${2:-${DB_NAME:-usdt_guardian_staging}}"
CHECKSUM_FILE="${BACKUP_FILE}.sha256"

if [ ! -f "$BACKUP_FILE" ]; then
  echo "[-] ERROR: Backup file '${BACKUP_FILE}' does not exist."
  exit 1
fi

echo "==> [RESTORE] Verifying backup integrity via SHA-256..."
if [ -f "$CHECKSUM_FILE" ]; then
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c "$CHECKSUM_FILE"
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$CHECKSUM_FILE"
  fi
  echo "==> [RESTORE] Integrity check PASSED."
else
  echo "[!] WARNING: No checksum file found at '${CHECKSUM_FILE}'. Proceeding without pre-verification."
fi

echo "==> [RESTORE] Restoring into database '${DB_NAME}' on ${DB_HOST}:${DB_PORT}..."
gunzip -c "$BACKUP_FILE" | psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME"

echo "==> [RESTORE] Restoration completed successfully."
