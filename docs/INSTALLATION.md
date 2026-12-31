# INSTALLATION.md — CyberSentinel AI

How to install and run CyberSentinel AI on a single workstation. Everything runs locally and
binds to `127.0.0.1`; all data is synthetic. **Never commit a real `.env`.**

## 1. Prerequisites

- **Docker + Docker Compose v2** (recommended path), OR local **Python 3.12** + **Node 20+** +
  **PostgreSQL 16** for the developer path.
- ~2 GiB free RAM for the running stack (measured peak ≈ 210 MiB for the API process).
- Optional: an **Anthropic API key** only if you want live LLM rationales (off by default).

## 2. Configure environment

```bash
cp infrastructure/.env.example infrastructure/.env
# Edit infrastructure/.env and set at least:
#   SECRET_KEY=<a long random string>
#   POSTGRES_PASSWORD=<a strong password>
#   BOOTSTRAP_ADMIN_PASSWORD=<>=12 chars>   # first-run admin; blank = skip auto-create
# Leave LLM_ENABLED=false and ANTHROPIC_API_KEY empty unless you intend to use the API.
```

The `.env` file is git-ignored. The API key (if set) is server-side only and is never logged.

## 3. Run with Docker (recommended)

```bash
docker compose -f infrastructure/docker-compose.yml up -d --build
# API:  http://127.0.0.1:8000   (health: /healthz · OpenAPI: /docs)
# Web:  http://127.0.0.1:5173
```

The API container runs database migrations on startup and (if `BOOTSTRAP_ADMIN_PASSWORD` is
set) creates the first admin user. Log in at the web URL.

## 4. Developer path (local, without Docker)

```bash
# PostgreSQL: create the app DB + a *_test DB for the suite
#   e.g. databases cybersentinel and cybersentinel_test, user cybersentinel

# Backend
cd backend
python3 -m venv .venv && . .venv/bin/activate
pip install '.[dev]'
export POSTGRES_HOST=127.0.0.1 POSTGRES_USER=cybersentinel POSTGRES_PASSWORD=... \
       POSTGRES_DB=cybersentinel SECRET_KEY=... ENVIRONMENT=development
alembic upgrade head
uvicorn app.main:app --host 127.0.0.1 --port 8000

# Frontend (separate terminal)
cd frontend
npm install
npm run dev        # http://127.0.0.1:5173
```

## 5. Populate synthetic data (optional, for a full demo)

As an **admin/analyst** via the dashboard or API:

```bash
# SIEM baseline (≈11k events at scale 1.0):  POST /api/v1/siem/generate {"scale":1.0}
# Seed the digital twin:                      POST /api/v1/twin/seed
# Replay a cross-lab scenario:                POST /api/v1/twin/scenarios/CSE-SCN-01/replay {"mode":"events"}
# Run a lab scan (e.g. phishing):             POST /api/v1/phishing/scan {"variant":"tuned"}
# Orchestrate all agents:                     POST /api/v1/agents/commander/sweep
```

See `docs/DEMO_SCRIPT.md` for the full reproducible sequence.

## 6. Verify

- `GET /healthz` → `{"status":"ok"}`.
- Log in; the dashboard shows live platform health.
- `GET /api/v1/reports/validation` → the system validation report (release status).
- Backend tests: `cd backend && . .venv/bin/activate && pytest` (needs the `*_test` DB).

## 7. Backup / restore

```bash
scripts/backup.sh                 # -> backups/*.dump (git-ignored)
scripts/restore.sh <backup.dump>  # restores, then run: alembic upgrade head
```

## 8. Troubleshooting

- **DB connection refused:** ensure PostgreSQL is up and the `POSTGRES_*` env matches.
- **Tests fail with a missing fixtures dir:** pass `WEBSEC_FIXTURES_DIR` / `IDENTITY_FIXTURES_DIR`
  pointing at `synthetic_data/websec` and `synthetic_data/identity` (see `docs/TESTING_STRATEGY.md`).
- **LLM "offline":** expected by default — set `LLM_ENABLED=true` + `ANTHROPIC_API_KEY` to enable.
