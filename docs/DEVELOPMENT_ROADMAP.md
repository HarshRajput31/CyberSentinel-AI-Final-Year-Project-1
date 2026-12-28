# DEVELOPMENT_ROADMAP.md

**Phase:** 00 · **Date:** 2026-12-23 · **Status:** Draft for approval

16-week MVP (P0 + P1 as capacity allows), then post-MVP (P2) and enterprise vision
(P3). Each phase ends with acceptance criteria met and owner approval. Code/installs
begin only after Phase 00 is approved.

## 1. Phase map

```mermaid
gantt
    title CyberSentinel AI — 16-week MVP
    dateFormat  YYYY-MM-DD
    axisFormat  W%W
    section Foundation
    P00 Architecture & Reqs      :done,   p00, 2026-12-23, 3d
    P01 Env setup & scaffolding  :        p01, after p00, 7d
    P02 Core platform (API/DB/Q) :        p02, after p01, 14d
    section SIEM & first agent
    P03 SIEM ingest/search/rules :        p03, after p02, 14d
    P04 A4 SOC triage + L3 loop  :        p04, after p03, 14d
    section Detection agents
    P05 L4 + A5 phishing         :        p05, after p04, 14d
    P06 L5 static + A6 malware   :        p06, after p05, 14d
    section Dashboard & twin
    P07 SVC-WEB dashboard        :        p07, after p06, 14d
    P08 SVC-TWIN + L1/L2 + A2/A3 :        p08, after p07, 10d
    section Hardening
    P09 A1 orchestration + E2E   :        p09, after p08, 7d
    P10 Harden, test, demo prep  :        p10, after p09, 7d
```

## 2. Phases & acceptance criteria

### Phase 00 — Architecture & Requirements *(this phase)*
Deliver CLAUDE.md + all docs with diagrams, RTM, budgets, acceptance criteria.
**Accept when:** owner approves the readiness report. **No code, no installs.**

### Phase 01 — Environment setup & scaffolding *(wk 1)*
Install deps (venv, backend/frontend deps, DB client, optional KVM), decide ADR-0007
SIEM store, write Compose skeleton + env templates, module skeletons (no logic).
**Accept when:** `docker compose up` starts empty services + DB; `/healthz` green;
repo scaffolding matches CLAUDE.md §5; TC-006 passes.

### Phase 02 — Core platform *(wk 2–3)* — FR-001..007
SVC-API (auth, RBAC, OpenAPI), SVC-DB schema + migrations + seeds, SVC-QUEUE jobs.
**Accept when:** login works; RBAC enforced; async job runs; TC-001..007 pass.

### Phase 03 — Centralized SIEM *(wk 4–5)* — FR-010..012,015
Event ingest + normalized schema, store/search, Sigma-style rule engine → alerts.
**Accept when:** synthetic events ingest, searchable <5 s over 7 days, rules raise
alerts; TC-010..012 pass within resource budget (TC-090).

### Phase 04 — SOC triage loop *(wk 6–7)* — FR-040,025,020(partial),029
L3 generators + A4 + SVC-LLM gateway. End-to-end ingest→detect→triage→finding.
**Accept when:** an alert is auto-triaged with rationale; TC-025,040,029 pass. **MVP
spine complete.**

### Phase 05 — Phishing detection *(wk 8–9)* — FR-041,023,028
L4 corpus generator + A5 CPU-ML classifier + explainability.
**Accept when:** classifier meets metric targets on held-out set; finding explained;
TC-023,041,028 pass.

### Phase 06 — Malware static analysis *(wk 10–11)* — FR-042,024
L5 isolated intake + A6 static analysis (hash/type/strings/entropy/YARA).
**Accept when:** artifact analyzed with no execution/egress; isolation verified;
TC-024,042,091 pass.

### Phase 07 — Enterprise dashboard *(wk 12–13)* — FR-050..052
SVC-WEB: health, labs, search, agent console, incidents.
**Accept when:** operator can run the whole demo from the UI; TC-050..052 pass.

### Phase 08 — Digital twin + identity/web labs *(wk 14)* — FR-045,043,044,026,027
SVC-TWIN model; L1/L2 generators; A2/A3.
**Accept when:** twin-driven telemetry flows to SIEM; A2/A3 return findings;
TC-045 passes.

### Phase 09 — Orchestration + end-to-end *(wk 15)* — FR-020,013,054
A1 routing/aggregation; incident correlation + ATT&CK mapping; scripted scenario.
**Accept when:** one request routed across agents into a single summary; a scenario
runs end-to-end; TC-020,013 pass.

### Phase 10 — Hardening, testing, demo *(wk 16)* — NFR-*, DEMONSTRATION_PLAN
Security pass, full test run, performance check, docs sync, demo rehearsal.
**Accept when:** all P0 RTM tests green; NFR-001/002/003 verified; demo script runs
clean (see DEMONSTRATION_PLAN).

## 3. MVP vs future split

| Band | Content |
|------|---------|
| **MVP (P0)** | API/DB/Queue, SIEM core, A4+A5+A6(static), L3/L4/L5, dashboard core, SVC-LLM |
| **MVP stretch (P1)** | RBAC, audit, incidents+ATT&CK, SVC-TWIN model, L1/L2, A2/A3, A1 orchestration, per-lab UI |
| **Post-MVP (P2)** | L5 dynamic/KVM detonation, scenario engine, reporting/export, websockets, vulnerable-app L2, AD container L1 |
| **Enterprise (P3)** | Multi-node/HA, multi-tenant SaaS, larger twin, marketplace of detections, managed deployment (see COMMERCIALIZATION_STRATEGY) |

## 4. Risks to the schedule
See `KNOWN_ISSUES.md` (KI-001 memory budget, KI-002 SIEM store choice, KI-003 KVM
access, KI-004 LLM cost/latency). Each has a mitigation and a fallback that keeps the
P0 line intact.
