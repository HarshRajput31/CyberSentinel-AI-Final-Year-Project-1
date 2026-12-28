# CyberSentinel AI

## Final Year Project 1

**Developer:** Harsh Santosh Rajput

**Project Category:** Cybersecurity, Artificial Intelligence,
SOC, DevSecOps and Defensive Security Research.

## Project Overview

CyberSentinel AI is an integrated AI-powered cybersecurity
research, education and defense platform.

## Core Security Labs

1. Active Directory Security and Defense Lab
2. Web Application Security and WAF Defense Lab
3. SIEM and SOC Log Monitoring Lab
4. AI-Powered Phishing Simulation and Detection Lab
5. Isolated Malware Analysis Sandbox

## AI Agents

- CyberSentinel Commander
- Identity Security Analyst
- Application Security Analyst
- SOC Intelligence Analyst
- Phishing Detection Analyst
- Malware Analysis Agent

## Technology Stack

- Python
- FastAPI
- React
- TypeScript
- PostgreSQL
- Docker
- KVM
- Machine Learning
- Large Language Models

## Development Status

Phase 05: Active Directory Security & Defense (L1 / A2) — identity security monitoring over
a synthetic AD inventory and prerecorded Windows/Sysmon events: privileged-account &
group-membership auditing, password-policy + GPO review, Kerberos/NTLM + lockout +
unusual-login + privilege-change detection, identity risk scoring, incident timelines,
ATT&CK classification, remediation recommendations and before/after posture — integrated
into the central SIEM, with a live L1 dashboard. No Windows VM is run (optional/deferred);
all data is synthetic. Phase 04 delivered L2 Web/WAF defense (SVC-WEBSEC); Phase 03 the
PostgreSQL-backed SIEM. Phases 00–04 complete. See `docs/PROJECT_STATUS.md`.

## Quick start (local, after Phase 01)

```bash
# 1. Configure environment (never commit the real .env)
cp infrastructure/.env.example infrastructure/.env
#    then set SECRET_KEY, POSTGRES_PASSWORD, and (optional) BOOTSTRAP_ADMIN_PASSWORD

# 2. Build & run the stack (binds to 127.0.0.1 only)
docker compose -f infrastructure/docker-compose.yml up -d --build
#    API:  http://127.0.0.1:8000   (health: /healthz, docs: /docs)
#    Web:  http://127.0.0.1:5173

# 3. Backend tests (needs a PostgreSQL test DB named *_test)
cd backend && python3 -m venv .venv && . .venv/bin/activate && pip install '.[dev]'
pytest            # ruff check app tests | mypy app

# 3b. Frontend tests
cd frontend && npm install
npm run typecheck && npm run test          # vitest unit tests
npx playwright install chromium && npm run test:e2e   # Playwright e2e

# 4. Backup / restore
scripts/backup.sh            # -> backups/*.sql.gz (git-ignored)
scripts/restore.sh <file>    # destructive; asks for confirmation
```

## Security Policy

All research is restricted to isolated training environments,
synthetic datasets and authorized defensive security activities.

## Copyright

Copyright (c) 2026 Harsh Santosh Rajput.
All rights reserved.
