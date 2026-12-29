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

Phase 06: AI Phishing Detection (L4 / A5) — an explainable, CPU-only machine-learning email
security lab over a synthetic labelled corpus: dataset ingestion/validation/quality, header
+ SPF/DKIM/DMARC + URL + attachment + linguistic feature extraction, **TF-IDF + Logistic
Regression** (explainable, classifier of record) compared against Random Forest, with
**measured** metrics (accuracy, precision, recall, F1, ROC-AUC, confusion matrix, FPR/FNR,
train time, inference latency) on a **leakage-controlled held-out split**, explainable
per-message risk scoring, a model version registry + drift monitoring, before/after
comparison, and a **local-only** awareness simulation — integrated into the central SIEM
and surfaced on a live L4 dashboard. **No email is ever sent**; all identities are fictional
and all data is synthetic (with an opt-in local external-corpus adapter). Phase 05 delivered
L1 AD/identity defense; Phase 04 L2 Web/WAF (SVC-WEBSEC); Phase 03 the PostgreSQL-backed
SIEM. Phases 00–05 complete; Phase 06 implemented & validated, pending approval. See
`docs/PROJECT_STATUS.md`.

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
