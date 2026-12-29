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

Phase 07: Static Malware Analysis (L5 / A6) — a **static-only**, CPU-only file-analysis and
defensive threat-intelligence lab over a synthetic, benign artifact corpus: file
identification (in-house magic bytes), MD5/SHA-1/SHA-256 hashing, entropy analysis, **PE
metadata** (`pefile`) + **digital-signature chain** (`asn1crypto`, metadata only), string +
IOC extraction, **YARA matching** (`yara-python`), prerecorded process/registry/network
analysis, duplicate and evidence-integrity detection, and an **explainable per-artifact
verdict** (risk = sum of named indicators). Includes a size-limited, non-executable upload
path and a live L5 dashboard, integrated into the central SIEM via a new `file` event source
and the reused `sysmon` source. **No artifact is ever executed**; the approved **EICAR** test
string is assembled at runtime; artifact bytes are never persisted or committed; the dynamic
VM sandbox is a separate, future (P2) capability. Phase 06 delivered L4 AI Phishing Detection
(SVC-PHISH); Phase 05 L1 AD/identity defense; Phase 04 L2 Web/WAF. Phases 00–06 complete;
Phase 07 implemented & validated, pending approval. See `docs/PROJECT_STATUS.md`.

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
