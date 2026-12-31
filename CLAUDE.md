# CLAUDE.md — CyberSentinel AI Engineering Protocol

> This file is the **permanent engineering protocol** for CyberSentinel AI. It is
> read at the start of every working session. It governs how work is planned,
> built, documented, secured and reviewed. When any other instruction conflicts
> with this file, this file wins unless the user overrides it in the moment.

---

## 1. Project identity

- **Name:** CyberSentinel AI
- **Type:** Final Year Project 1 — integrated AI-powered cybersecurity research,
  education and **defensive** security platform.
- **Owner / Developer:** Harsh Santosh Rajput
- **Repository:** `git@github.com:HarshRajput31/CyberSentinel-AI-Final-Year-Project-1.git`
- **Primary working directory:** `/home/harsh-rajput/CyberSentinel-AI`
- **Status:** Live-data integration in progress (Phase B/C increment: host collectors → provenance → SIEM → Event Explorer + monitoring modes; validated with real host telemetry). Phase 11 release docs done; tag `v1.0.0-mvp` proposed, not pushed. (See `docs/PROJECT_STATUS.md`.)

The platform is composed of **5 security labs**, **6 AI agents**, a **centralized
SIEM**, an **enterprise digital twin**, and an **enterprise dashboard**, all running
on a single workstation (see `docs/HARDWARE_ASSESSMENT.md`).

---

## 2. Canonical vocabulary (use these IDs everywhere)

All documents, code, commits and tickets reference these identifiers. Never invent
parallel names for the same thing.

### Labs
| ID | Lab | Agent owner |
|----|-----|-------------|
| **L1** | Active Directory Security & Defense Lab | A2 |
| **L2** | Web Application Security & WAF Defense Lab | A3 |
| **L3** | SIEM & SOC Log Monitoring Lab | A4 |
| **L4** | AI-Powered Phishing Simulation & Detection Lab | A5 |
| **L5** | Isolated Malware Analysis Sandbox | A6 |

### AI Agents
| ID | Agent | Scope |
|----|-------|-------|
| **A1** | CyberSentinel Commander | Orchestration, routing, cross-lab correlation |
| **A2** | Identity Security Analyst | L1 — AD/identity telemetry & defense |
| **A3** | Application Security Analyst | L2 — web/WAF telemetry & defense |
| **A4** | SOC Intelligence Analyst | L3 — SIEM triage, alert enrichment |
| **A5** | Phishing Detection Analyst | L4 — email/URL phishing classification |
| **A6** | Malware Analysis Agent | L5 — static/behavioural artifact analysis |

### Platform services
| ID | Service |
|----|---------|
| **SVC-API** | Backend API (FastAPI) |
| **SVC-WEB** | Enterprise Dashboard (React + TypeScript) |
| **SVC-DB** | PostgreSQL (system of record) |
| **SVC-SIEM** | Centralized SIEM core (log ingest, index, search, alert) |
| **SVC-QUEUE** | Task/stream broker (Redis + worker pool) |
| **SVC-LLM** | LLM gateway (Anthropic Claude API, server-side only) |
| **SVC-TWIN** | Enterprise Digital Twin (simulated enterprise network/identity) |

### Requirement ID scheme
- `FR-NNN` functional requirement, `NFR-NNN` non-functional requirement.
- Every requirement carries a priority: **P0** (MVP, must-have) / **P1** (MVP,
  should-have) / **P2** (post-MVP) / **P3** (future / enterprise vision).
- Traceability lives in `docs/SOFTWARE_REQUIREMENTS.md` (RTM section): requirement →
  component → test case `TC-NNN`.

---

## 3. The engineering protocol (non-negotiable rules)

### 3.1 Phased delivery
Work proceeds in numbered phases. A phase is not "done" until its acceptance
criteria (in `docs/DEVELOPMENT_ROADMAP.md`) are met and `docs/PROJECT_STATUS.md` is
updated. **Phase 00 produces documentation only — no application code, no installed
dependencies.** Each later phase ends by waiting for explicit owner approval.

### 3.2 Documentation is the source of truth
- Design decisions are recorded in `docs/DECISION_LOG.md` (append-only, dated).
- Problems are tracked in `docs/KNOWN_ISSUES.md`; test outcomes in `docs/TEST_RESULTS.md`.
- Docs are updated **in the same change** as the code they describe. A code change
  that invalidates a doc is incomplete until the doc is fixed.

### 3.3 Security-first, defensive-only (hard boundary)
- This project is **defensive**. All offensive-looking capability (phishing
  simulation, malware handling, attack emulation) exists **only** to generate
  telemetry and train/evaluate detection, **inside isolated lab environments on
  synthetic data**. See `docs/SECURITY_POLICY.md`.
- **Never** target real third parties, real inboxes, real credentials or external
  infrastructure. No live malware leaves L5's isolation boundary. No real PII.
- Secrets never enter git. `.env*`, keys, PEM, pcaps, VM disk images are git-ignored.
  Verify before every commit.
- Live malware samples, capture files and generated reports are **never committed**.

### 3.4 Resource honesty
The workstation is modest (4 cores, 15 GiB RAM, no usable GPU). Every design must
fit a documented **resource budget** (`docs/SYSTEM_ARCHITECTURE.md` §Resource Budget).
Designs that cannot run here are rejected or deferred to P3. Heavy VMs (L5) run **one
at a time**; ML is **CPU-only**; LLM inference is **API-based**, never local.

### 3.5 Change discipline
- Trunk is `main`. Feature work happens on branches; never commit directly to `main`
  without the owner's say-so. Commit/push only when the owner asks.
- Conventional-commit style messages (`feat:`, `fix:`, `docs:`, `chore:`, `test:`…).
- Every PR/commit that changes behaviour references the `FR-`/`NFR-` it serves.

### 3.6 Testing
- No feature is "done" without a test mapped in the RTM. Strategy in
  `docs/TESTING_STRATEGY.md`. Target: unit + integration for P0; smoke/e2e for the
  dashboard happy paths.

### 3.7 Working style for the assistant
- Read-only assessment before design; design before code.
- Prefer the smallest change that satisfies the requirement.
- Surface trade-offs and resource costs explicitly; do not silently assume cloud.
- At the end of each phase, present a readiness report and **wait for approval**.

---

## 4. Technology stack (baseline, see architecture doc for rationale)

| Layer | Choice | Notes |
|-------|--------|-------|
| OS / host | Ubuntu 24.04 LTS | single workstation |
| Isolation | Docker + Compose v2 | container-first; KVM/QEMU for L5 only |
| Backend | Python 3.12 + FastAPI | async API, Pydantic models |
| Workers | Redis + RQ/Celery worker | async agent & ingest jobs |
| Datastore | PostgreSQL 16 | system of record |
| SIEM store | OpenSearch (single node) *or* lightweight log store | budget-gated; see ADR |
| Frontend | React 18 + TypeScript + Vite | enterprise dashboard |
| ML | scikit-learn / lightweight models | **CPU-only** |
| LLM | Anthropic Claude API | server-side gateway, never client-side keys |

---

## 5. Repository layout

```
agents/{commander,identity_analyst,web_analyst,soc_analyst,phishing_analyst,malware_analyst}
backend/            # FastAPI app, services, agent runtime
frontend/           # React + TS dashboard
labs/{active_directory,web_waf,siem_soc,phishing,malware}
digital_twin/       # SVC-TWIN simulated enterprise
detection_rules/    # Sigma / YARA / WAF rules (defensive)
synthetic_data/     # generators + fixtures (NO real data)
database/           # schema, migrations, seeds
infrastructure/     # compose files, Dockerfiles, env templates
configs/            # service configuration
scripts/            # operational scripts
security_policies/  # policy-as-text, lab isolation rules
reports/            # generated output (git-ignored)
tests/              # unit/integration/e2e
docs/               # all project documentation (this is authoritative)
```

---

## 6. Document index (docs/)

Requirements · Architecture · Roadmap · Security Policy · Agent Specs · Database
Design · API Specs · Testing Strategy · Hardware Assessment · Threat Model · Lab
Specs · Project Status · Decision Log · Known Issues · Test Results ·
Validation Report · Commercialization Strategy · Demonstration Plan · Project Report ·
Installation · User Manual · Developer Guide · Diagrams · Demo Script · Viva Q&A ·
Presentation Outline. (Root: README, CHANGELOG, RELEASE_NOTES.)

---

*Protocol version 1.0 — established in Phase 00 on 2026-12-23.*
