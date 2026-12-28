#!/usr/bin/env bash
# CyberSentinel AI — measure resource consumption of the running compose stack (NFR-001).
# Prints a one-shot snapshot of per-container CPU/MEM plus host totals, and writes a
# JSON line to reports/resource_measurements.log (git-ignored) for tracking over time.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="$REPO_ROOT/infrastructure/docker-compose.yml"
OUT_DIR="$REPO_ROOT/reports"
mkdir -p "$OUT_DIR"

echo "=== Host memory ==="
free -h
echo ""
echo "=== Per-container usage (compose: cybersentinel) ==="
docker compose -f "$COMPOSE_FILE" ps --format '{{.Name}}' | while read -r name; do
  [ -z "$name" ] && continue
  docker stats --no-stream --format \
    "{{.Name}}\tCPU {{.CPUPerc}}\tMEM {{.MemUsage}} ({{.MemPerc}})" "$name" || true
done

TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
TOTAL_MB="$(docker stats --no-stream --format '{{.MemUsage}}' \
  $(docker compose -f "$COMPOSE_FILE" ps -q) 2>/dev/null \
  | awk '{print $1}' | sed 's/MiB//;s/GiB/*1024/' | paste -sd+ - | bc 2>/dev/null || echo 0)"

echo "{\"ts\":\"$TS\",\"stack_mem_mb_approx\":${TOTAL_MB:-0}}" >> "$OUT_DIR/resource_measurements.log"
echo ""
echo "[measure] approx stack memory: ${TOTAL_MB:-?} MB  (logged to reports/resource_measurements.log)"
