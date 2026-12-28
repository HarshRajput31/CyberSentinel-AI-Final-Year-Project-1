#!/usr/bin/env bash
# Wait for the database, apply migrations, then exec the given command.
set -euo pipefail

host="${POSTGRES_HOST:-db}"
port="${POSTGRES_PORT:-5432}"

echo "[entrypoint] waiting for database ${host}:${port} ..."
for i in $(seq 1 30); do
  if python -c "import socket,sys; s=socket.socket(); s.settimeout(2); s.connect(('${host}', ${port}))" 2>/dev/null; then
    echo "[entrypoint] database reachable."
    break
  fi
  if [ "$i" -eq 30 ]; then
    echo "[entrypoint] database not reachable after 30 attempts; exiting." >&2
    exit 1
  fi
  sleep 2
done

echo "[entrypoint] applying migrations (alembic upgrade head) ..."
alembic upgrade head

echo "[entrypoint] starting: $*"
exec "$@"
