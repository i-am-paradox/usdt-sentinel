#!/usr/bin/env bash
# ==============================================================================
# USDT Guardian Pro — Database Backup Script
# Creates an immutable, timestamped SQL dump with SHA-256 integrity digest.
# ==============================================================================
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-./backups}"
TIMESTAMP="$(date -u +"%Y%m%d_%H%M%SZ")"
BACKUP_FILE="${BACKUP_DIR}/usdt_guardian_backup_${TIMESTAMP}.sql.gz"
CHECKSUM_FILE="${BACKUP_FILE}.sha256"

mkdir -p "$BACKUP_DIR"

DB_HOST="${DB_HOST:-localhost}"
DB_PORT="${DB_PORT:-5432}"
DB_USER="${DB_USER:-postgres}"
DB_NAME="${DB_NAME:-usdt_guardian_staging}"

echo "==> [BACKUP] Starting backup for database '${DB_NAME}' on ${DB_HOST}:${DB_PORT}..."

if ! command -v pg_dump >/dev/null 2>&1; then
  echo "[-] ERROR: 'pg_dump' utility not found on PATH."
  exit 1
fi

pg_dump -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" \
  --no-owner \
  --no-privileges \
  --clean \
  --if-exists \
  | gzip -9 > "$BACKUP_FILE"

echo "==> [BACKUP] Generating SHA-256 checksum..."
if command -v shasum >/dev/null 2>&1; then
  shasum -a 256 "$BACKUP_FILE" > "$CHECKSUM_FILE"
elif command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$BACKUP_FILE" > "$CHECKSUM_FILE"
fi

FILE_SIZE="$(du -h "$BACKUP_FILE" | cut -f1)"
echo "==> [BACKUP] Completed successfully: ${BACKUP_FILE} (${FILE_SIZE})"
echo "==> [BACKUP] Integrity hash saved to: ${CHECKSUM_FILE}"
