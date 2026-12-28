# SOFTWARE_REQUIREMENTS.md

**Phase:** 00 · **Date:** 2026-12-23 · **Status:** Draft for approval

Priorities: **P0** MVP must-have · **P1** MVP should-have · **P2** post-MVP ·
**P3** future/enterprise. IDs are stable and referenced across all docs.

---

## 1. Scope

CyberSentinel AI is a single-workstation, defensive cybersecurity platform providing
five isolated labs (L1–L5), six AI analyst agents (A1–A6), a centralized SIEM
(SVC-SIEM), an enterprise digital twin (SVC-TWIN) and an enterprise dashboard
(SVC-WEB), backed by a FastAPI service (SVC-API), PostgreSQL (SVC-DB), a task broker
(SVC-QUEUE) and an LLM gateway (SVC-LLM).

**In scope (MVP, 16 weeks):** telemetry generation from labs on synthetic data,
central ingestion and search, agent-assisted triage/detection, a unified dashboard,
and a digital twin driving realistic scenarios.
**Out of scope (MVP):** multi-tenant SaaS, distributed/clustered deployment, live
malware detonation at scale, real email delivery, external attack surface.

---

## 2. Functional requirements

### 2.1 Platform & API (SVC-API, SVC-DB, SVC-QUEUE)
| ID | Requirement | Priority |
|----|-------------|:--------:|
| FR-001 | Provide a versioned REST API (`/api/v1`) with OpenAPI schema. | P0 |
| FR-002 | Authenticate users (local accounts, hashed credentials) and issue session/JWT tokens. | P0 |
| FR-003 | Role-based access control: `admin`, `analyst`, `viewer`. | P1 |
| FR-004 | Persist all entities in PostgreSQL with migrations. | P0 |
| FR-005 | Run long tasks (ingest, agent analysis, scenario runs) asynchronously via SVC-QUEUE. | P0 |
| FR-006 | Expose health/readiness endpoints and structured logs for every service. | P0 |
| FR-007 | Full audit log of user and agent actions. | P1 |

### 2.2 Centralized SIEM (SVC-SIEM)
| ID | Requirement | Priority |
|----|-------------|:--------:|
| FR-010 | Ingest events from all labs via a normalized event schema (ECS-inspired). | P0 |
| FR-011 | Store and index events for time-ranged full-text + field search. | P0 |
| FR-012 | Evaluate detection rules (Sigma-style) against incoming events to raise alerts. | P0 |
| FR-013 | Correlate related alerts into incidents. | P1 |
| FR-014 | Provide dashboards: event volume, top sources, alert trends, MITRE ATT&CK coverage. | P1 |
| FR-015 | Retention & rollover policy for indexes within disk budget. | P1 |

### 2.3 AI Agents (A1–A6, SVC-LLM)
| ID | Requirement | Priority |
|----|-------------|:--------:|
| FR-020 | A1 Commander routes a user request/alert to the correct specialist agent and aggregates results. | P0 |
| FR-021 | Each specialist agent (A2–A6) exposes an `analyze(context) → finding` contract. | P0 |
| FR-022 | Agents combine a **deterministic analyzer** (rules/ML) with an **LLM reasoning layer** (SVC-LLM) for explanation. | P0 |
| FR-023 | A5 classifies a phishing email/URL (phish/benign + score + rationale). | P0 |
| FR-024 | A6 performs **static** analysis of a submitted artifact (hashes, strings, YARA, metadata) and returns a risk summary. | P0 |
| FR-025 | A4 triages a SIEM alert: enrich, de-duplicate, suggest severity and next action. | P0 |
| FR-026 | A2 analyzes AD/identity events (e.g. suspicious logons, Kerberos anomalies) on synthetic logs. | P1 |
| FR-027 | A3 analyzes web/WAF events (injection, anomalous requests) on synthetic logs. | P1 |
| FR-028 | Every agent finding is explainable: inputs, features/rules fired, confidence, and LLM rationale are recorded. | P0 |
| FR-029 | LLM calls go only through SVC-LLM (server-side key, prompt/response logging, no secrets/PII in prompts). | P0 |
| FR-030 | A6 performs **dynamic/behavioural** analysis in an isolated VM sandbox. | P2 |

### 2.4 Labs (L1–L5) & Digital Twin (SVC-TWIN)
| ID | Requirement | Priority |
|----|-------------|:--------:|
| FR-040 | L3 (SIEM/SOC) lab ingests synthetic multi-source logs and is the reference integration lab. | P0 |
| FR-041 | L4 (phishing) generates **synthetic** phishing + benign corpora and feeds A5. | P0 |
| FR-042 | L5 (malware) accepts artifacts into an **isolated** workspace and feeds A6 static analysis. | P0 |
| FR-043 | L1 (AD) emits synthetic identity/authentication telemetry into SVC-SIEM. | P1 |
| FR-044 | L2 (web/WAF) emits synthetic web/WAF telemetry into SVC-SIEM. | P1 |
| FR-045 | SVC-TWIN models a small enterprise (users, hosts, services, network segments) and drives scenario generation across labs. | P1 |
| FR-046 | Scenario engine runs scripted attack→detection scenarios end to end for demos. | P2 |
| FR-047 | L5 full-VM detonation with network isolation and artifact capture. | P2 |

### 2.5 Enterprise Dashboard (SVC-WEB)
| ID | Requirement | Priority |
|----|-------------|:--------:|
| FR-050 | Single-pane dashboard: platform health, labs status, recent alerts/incidents. | P0 |
| FR-051 | Event/alert search UI backed by SVC-SIEM. | P0 |
| FR-052 | Agent console: submit an item (email/URL/artifact/alert), view agent finding + rationale. | P0 |
| FR-053 | Per-lab views (L1–L5) with their telemetry and controls. | P1 |
| FR-054 | Incident view with timeline and MITRE ATT&CK mapping. | P1 |
| FR-055 | Reporting/export (PDF/CSV) of incidents and agent findings. | P2 |
| FR-056 | Multi-user real-time updates (websockets). | P2 |

---

## 3. Non-functional requirements

| ID | Requirement | Priority |
|----|-------------|:--------:|
| NFR-001 | **Resource:** full MVP runs within host budget (§HARDWARE); heavy SIEM store and L5 VM never required simultaneously. | P0 |
| NFR-002 | **Isolation:** labs run in dedicated Docker networks; L5 has no outbound internet; no real data anywhere. | P0 |
| NFR-003 | **Security:** no secrets in git; keys via env; TLS for any non-localhost exposure; dependency pinning. | P0 |
| NFR-004 | **Performance:** API p95 < 500 ms for non-analysis endpoints; SIEM search over 7-day window < 5 s. | P1 |
| NFR-005 | **Agent latency:** an agent finding returns < 30 s (static/ML + one LLM round-trip). | P1 |
| NFR-006 | **Reliability:** services restart cleanly via Compose; ingest is idempotent. | P1 |
| NFR-007 | **Observability:** structured logs + health endpoints + basic metrics for every service. | P1 |
| NFR-008 | **Maintainability:** typed code (Pydantic/TS), lin/format in CI, docs updated with code. | P1 |
| NFR-009 | **Privacy/compliance:** synthetic data only; data handling documented in SECURITY_POLICY. | P0 |
| NFR-010 | **Portability:** one `docker compose up` brings the platform up from a clean checkout (after Phase 01 setup). | P1 |
| NFR-011 | **Cost:** LLM spend bounded by caching + rate limits + token budgets per agent call. | P1 |
| NFR-012 | **Scalability to enterprise** (multi-node, HA, multi-tenant). | P3 |

---

## 4. Requirements Traceability Matrix (RTM)

Requirement → primary component(s) → test case. Test cases defined in
`docs/TESTING_STRATEGY.md`; tracked in `docs/TEST_RESULTS.md`.

| Req | Component(s) | Test case(s) |
|-----|--------------|--------------|
| FR-001 | SVC-API | TC-001 |
| FR-002 | SVC-API, SVC-DB | TC-002 |
| FR-003 | SVC-API | TC-003 |
| FR-004 | SVC-DB | TC-004 |
| FR-005 | SVC-QUEUE, SVC-API | TC-005 |
| FR-006 | all services | TC-006 |
| FR-007 | SVC-API, SVC-DB | TC-007 |
| FR-010 | SVC-SIEM | TC-010 |
| FR-011 | SVC-SIEM | TC-011 |
| FR-012 | SVC-SIEM, detection_rules | TC-012 |
| FR-013 | SVC-SIEM | TC-013 |
| FR-014 | SVC-SIEM, SVC-WEB | TC-014 |
| FR-020 | A1 | TC-020 |
| FR-021 | A2–A6 | TC-021 |
| FR-022 | A2–A6, SVC-LLM | TC-022 |
| FR-023 | A5, L4 | TC-023 |
| FR-024 | A6, L5 | TC-024 |
| FR-025 | A4, SVC-SIEM | TC-025 |
| FR-026 | SVC-IDENTITY (L1) | TC-026 |
| FR-027 | SVC-WEBSEC (L2) | TC-027 |
| FR-028 | A1–A6, SVC-DB | TC-028 |
| FR-029 | SVC-LLM | TC-029 |
| FR-040 | L3, SVC-SIEM | TC-040 |
| FR-043 | SVC-IDENTITY (L1), SVC-SIEM | TC-043 |
| FR-044 | SVC-WEBSEC (L2), SVC-SIEM | TC-044 |
| FR-041 | L4, A5 | TC-041 |
| FR-042 | L5, A6 | TC-042 |
| FR-045 | SVC-TWIN | TC-045 |
| FR-050 | SVC-WEB | TC-050 |
| FR-051 | SVC-WEB, SVC-SIEM | TC-051 |
| FR-052 | SVC-WEB, A1 | TC-052 |
| NFR-001 | host/compose | TC-090 |
| NFR-002 | labs/networks | TC-091 |
| NFR-003 | repo/CI | TC-092 |
| NFR-005 | agents | TC-093 |

(P2/P3 requirements enter the RTM when scheduled.)

---

## 5. MVP cut line

**MVP = every P0, plus P1 as capacity allows.** The minimum demonstrable system is:
SVC-API + SVC-DB + SVC-QUEUE + SVC-SIEM + SVC-WEB + A1 + A4/A5/A6 over L3/L4/L5 on
synthetic data. L1/L2/A2/A3 and SVC-TWIN scenario engine are the P1 expansion within
the 16 weeks. Everything P2/P3 is explicitly deferred (see
`docs/DEVELOPMENT_ROADMAP.md`).
