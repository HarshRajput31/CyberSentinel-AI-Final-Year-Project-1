# CyberSentinel AI

> **Status:** MVP release candidate **v1.0.0-mvp** (proposed) · release gate **CLEARED** ·
> research/education platform — **not production-ready without independent validation**.
> All data is **synthetic**; the platform is **defensive-only**.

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

Phase 10: System Integration & Quality Validation — a complete, honest validation of the
platform with enterprise reporting. **Release status: CLEARED** (no unresolved critical
security issue). Measured MVP scorecard **8/8**: 11,325-event capacity, 31 detection rules,
5 labs, 6 agents, evidence-referenced findings, reproducible phishing eval (F1 0.9091), peak
RSS ~210 MiB, and a unified cross-lab incident. A 20-item **security-control validation
matrix** (19 pass / 1 partial / 0 fail) backs a **release-readiness gate** that blocks only on
critical security issues. New defensive security-regression tests cover prompt-injection
resistance, secret non-leakage, AI permission boundaries and evidence integrity. A live
**Reports dashboard** + `/api/v1/reports/*` generate the platform validation report, posture
scorecard, ATT&CK coverage, and per-lab / per-agent / incident reports with evidence —
computed from live DB records (never fabricated), with Markdown/JSON export, a print/PDF
layout, RBAC and audit. See `docs/VALIDATION_REPORT.md`. **146 backend tests, 90% coverage,
ruff+mypy clean; 13 unit + 59 e2e.** Phases 00–09B complete; Phase 10 implemented & validated,
pending approval. See `docs/PROJECT_STATUS.md`.

Phase 09B: Agent Implementation & Integration — all **six AI agents** are now live. **A1
CyberSentinel Commander** orchestrates the five specialists, aggregates their evidence-backed
findings and **correlates them across laboratories** (by shared entity or ATT&CK technique);
**A2** (identity), **A3** (web/WAF), **A5** (phishing) and **A6** (malware) each drive their
lab's real analysis service under the shared `AgentFinding` contract, and **A4** (SOC triage)
is preserved. Each agent pairs a deterministic analyzer (the decision) with the SVC-LLM
reasoning layer (the rationale, offline by default), validates evidence, scores confidence,
persists + audits findings, and runs under per-agent resource and timeout limits with failure
isolation and analyst-only permission boundaries. Agents operate defensively over synthetic
data through approved analytical interfaces only. Ships live AI Commander + SOC Agent
dashboards. Phases 00–09 complete; Phase 09B implemented & validated, pending approval before
the Phase 10 system validation + reporting. See `docs/PROJECT_STATUS.md`.

Phase 09: A4 SOC Agent + SVC-LLM triage loop — the **SOC Intelligence Analyst (A4)** triages
SIEM alerts with a **deterministic core** (stored-event enrichment, de-duplication, severity/
verdict/confidence scoring, recommended next action) and an **SVC-LLM reasoning layer** that
writes the human-readable rationale. SVC-LLM is the platform's first Anthropic integration and
the sole LLM egress point: it **redacts secrets/PII**, caps prompt size and logs metadata only,
and is **off by default** — a deterministic offline rationale is used unless `LLM_ENABLED` and
`ANTHROPIC_API_KEY` are set (default model `claude-sonnet-5-6`), so tests, CI and the default
workstation run with no egress and no cost. Findings are persisted and auditable; triage
advances the alert to `triaged` and adds a case note to the correlated incident. Ships a live
SOC Agent (A4) dashboard. Phase 08 delivered the Enterprise Digital Twin; earlier phases the
five labs, SIEM and platform foundation. Phases 00–08 complete; Phase 09 implemented &
validated, pending approval. See `docs/PROJECT_STATUS.md`.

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

## Documentation

- **Get started:** [Installation](docs/INSTALLATION.md) · [User manual](docs/USER_MANUAL.md) ·
  [Developer guide](docs/DEVELOPER_GUIDE.md)
- **Academic:** [Project report](docs/PROJECT_REPORT.md) (abstract, objectives, literature
  review, feasibility, methodology, evaluation, limitations) ·
  [Software requirements + RTM](docs/SOFTWARE_REQUIREMENTS.md) · [Diagrams](docs/DIAGRAMS.md)
  (use-case / DFD / ERD / sequence) · [Architecture](docs/SYSTEM_ARCHITECTURE.md) ·
  [Threat model](docs/THREAT_MODEL.md)
- **Evaluation:** [Validation report](docs/VALIDATION_REPORT.md) · [Test results](docs/TEST_RESULTS.md) ·
  [Known issues](docs/KNOWN_ISSUES.md) · [Decision log](docs/DECISION_LOG.md)
- **Specs:** [API](docs/API_SPECIFICATIONS.md) · [Database](docs/DATABASE_DESIGN.md) ·
  [Labs](docs/LAB_SPECIFICATIONS.md) · [Agents](docs/AGENT_SPECIFICATIONS.md) ·
  [Security policy](docs/SECURITY_POLICY.md)
- **Release & demo:** [CHANGELOG](CHANGELOG.md) · [Release notes](RELEASE_NOTES.md) ·
  [Demo script](docs/DEMO_SCRIPT.md) · [Presentation outline](docs/PRESENTATION_OUTLINE.md) ·
  [Viva Q&A](docs/VIVA_QA.md) · [Commercialization](docs/COMMERCIALIZATION_STRATEGY.md)

## Security Policy

All research is restricted to isolated training environments,
synthetic datasets and authorized defensive security activities.

## Copyright

Copyright (c) 2026 Harsh Santosh Rajput.
All rights reserved.
