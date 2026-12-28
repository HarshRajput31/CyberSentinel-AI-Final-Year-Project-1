#!/usr/bin/env bash
# CyberSentinel AI — database restore (SVC-DB) from a backup.sh dump.
# DESTRUCTIVE: overwrites the current database contents. Confirmation required.
#
# Usage:  scripts/restore.sh <backup_file.sql.gz>
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="$REPO_ROOT/infrastructure/docker-compose.yml"
ENV_FILE="$REPO_ROOT/infrastructure/.env"

BACKUP_FILE="${1:-}"
if [ -z "$BACKUP_FILE" ] || [ ! -f "$BACKUP_FILE" ]; then
  echo "Usage: $0 <backup_file.sql.gz>" >&2
  exit 1
fi

# shellcheck disable=SC1090
[ -f "$ENV_FILE" ] && set -a && source "$ENV_FILE" && set +a
DB_NAME="${POSTGRES_DB:-cybersentinel}"
DB_USER="${POSTGRES_USER:-cybersentinel}"

echo "WARNING: this will OVERWRITE database '$DB_NAME' with $BACKUP_FILE"
read -r -p "Type 'restore' to continue: " confirm
[ "$confirm" = "restore" ] || { echo "Aborted."; exit 1; }

echo "[restore] restoring into '$DB_NAME' ..."
gunzip -c "$BACKUP_FILE" | docker compose -f "$COMPOSE_FILE" exec -T db \
  psql -U "$DB_USER" -d "$DB_NAME"

echo "[restore] done. Re-run migrations if the dump predates the current schema:"
echo "          docker compose -f infrastructure/docker-compose.yml exec api alembic upgrade head"
