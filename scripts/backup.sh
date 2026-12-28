#!/usr/bin/env bash
# CyberSentinel AI — database backup (SVC-DB).
# Dumps the PostgreSQL database from the running compose stack to a timestamped,
# compressed file under backups/ (git-ignored). Basic recovery procedure in restore.sh.
#
# Usage:  scripts/backup.sh [output_dir]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$REPO_ROOT/backups}"
COMPOSE_FILE="$REPO_ROOT/infrastructure/docker-compose.yml"
ENV_FILE="$REPO_ROOT/infrastructure/.env"

# Load DB credentials from the (git-ignored) env file.
# shellcheck disable=SC1090
[ -f "$ENV_FILE" ] && set -a && source "$ENV_FILE" && set +a

DB_NAME="${POSTGRES_DB:-cybersentinel}"
DB_USER="${POSTGRES_USER:-cybersentinel}"

mkdir -p "$OUT_DIR"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="$OUT_DIR/cybersentinel_${DB_NAME}_${TS}.sql.gz"

echo "[backup] dumping '$DB_NAME' -> $OUT_FILE"
docker compose -f "$COMPOSE_FILE" exec -T db \
  pg_dump -U "$DB_USER" -d "$DB_NAME" --clean --if-exists | gzip > "$OUT_FILE"

# Retain last 14 dumps (configurable policy mirrors configs/retention.yaml).
ls -1t "$OUT_DIR"/cybersentinel_*.sql.gz 2>/dev/null | tail -n +15 | xargs -r rm -f

echo "[backup] done: $OUT_FILE ($(du -h "$OUT_FILE" | cut -f1))"
