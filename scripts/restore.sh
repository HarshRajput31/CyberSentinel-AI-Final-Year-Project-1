#!/usr/bin/env bash
# CyberSentinel AI — database restore (SVC-DB / PostgreSQL).
# Restores a logical backup produced by scripts/backup.sh into POSTGRES_DB.
# Usage: scripts/restore.sh <backup.dump>
set -euo pipefail

: "${POSTGRES_HOST:=127.0.0.1}"
: "${POSTGRES_PORT:=5432}"
: "${POSTGRES_USER:=cybersentinel}"
: "${POSTGRES_DB:=cybersentinel}"

DUMP="${1:?usage: restore.sh <backup.dump>}"
[ -f "$DUMP" ] || { echo "backup file not found: $DUMP" >&2; exit 1; }

echo "Restoring ${DUMP} -> ${POSTGRES_DB} (existing objects are dropped/recreated)"
PGPASSWORD="${POSTGRES_PASSWORD:-}" pg_restore \
  -h "$POSTGRES_HOST" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" \
  -d "$POSTGRES_DB" --clean --if-exists --no-owner "$DUMP"
echo "Restore complete. Run 'alembic upgrade head' to ensure the schema is current."
