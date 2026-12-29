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

Phase 08: Enterprise Digital Twin (SVC-TWIN) — a fully **synthetic**, fictional organisation
("CyberSentinel Enterprise" on the reserved domain `cybersentinel.test`) that is the
platform's canonical cast and the driver of deterministic, replayable incident scenarios. A
seeded generator builds **100 employees** across 8 departments, 122 assets
(workstations/servers/web-apps/cloud/email-infra) with business-critical classifications,
fictional admin accounts and security policies. **Prerecorded cross-lab scenarios** replay
through the SIEM pipeline and — because their events share the attacker IP — correlate into a
single **unified incident** spanning **email + identity + web + file analysis + SIEM/cloud**
telemetry, with deterministic replay, precise reset and reproducible datasets. Ships a live
Asset Inventory, a Digital Twin visualization and scenario selection/replay UI; the SIEM and
phishing generators are twin-aware via a shared cast. **No real company data is ever used**;
every entity and event is tagged synthetic. Phase 07 delivered L5 static malware analysis;
Phase 06 L4 phishing detection; earlier phases L1/L2/L3 and the platform foundation. Phases
00–07 complete; Phase 08 implemented & validated, pending approval. See `docs/PROJECT_STATUS.md`.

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
