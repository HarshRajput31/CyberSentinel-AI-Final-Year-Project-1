#!/usr/bin/env bash
# CyberSentinel AI — database backup (SVC-DB / PostgreSQL).
# Creates a compressed logical backup. Synthetic data only; no secrets are embedded
# (credentials come from the environment, never committed). See docs/SECURITY_POLICY.md.
set -euo pipefail

: "${POSTGRES_HOST:=127.0.0.1}"
: "${POSTGRES_PORT:=5432}"
: "${POSTGRES_USER:=cybersentinel}"
: "${POSTGRES_DB:=cybersentinel}"
BACKUP_DIR="${BACKUP_DIR:-backups}"   # git-ignored

mkdir -p "$BACKUP_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$BACKUP_DIR/cybersentinel_${POSTGRES_DB}_${STAMP}.dump"

echo "Backing up ${POSTGRES_DB} -> ${OUT}"
PGPASSWORD="${POSTGRES_PASSWORD:-}" pg_dump \
  -h "$POSTGRES_HOST" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" \
  -d "$POSTGRES_DB" -Fc -f "$OUT"
echo "Done: $OUT ($(du -h "$OUT" | cut -f1))"
