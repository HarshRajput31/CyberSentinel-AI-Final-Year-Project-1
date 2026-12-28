# TESTING_STRATEGY.md

**Phase:** 00 · **Date:** 2026-12-23 · **Status:** Draft for approval

Tests map to requirements via the RTM (`SOFTWARE_REQUIREMENTS.md` §4). No P0 feature
is "done" without its test passing (CLAUDE.md §3.6). Results are recorded in
`TEST_RESULTS.md`.

## 1. Test pyramid

```mermaid
graph TB
    E2E["E2E / demo scenarios (few)"] --> INT["Integration (ingest→detect→triage, API+DB+SIEM)"]
    INT --> UNIT["Unit (analyzers, schema, rules, utils) — many"]
    subgraph Special
        SEC["Security & isolation checks"]
        ML["ML evaluation (A5/A6)"]
        PERF["Performance / resource budget"]
    end
```

- **Unit** (pytest / vitest): analyzers, normalizers, rule matching, schemas, auth,
  RBAC, React components.
- **Integration** (pytest + ephemeral Compose services): ingest pipeline, agent jobs,
  API↔DB↔SIEM, queue.
- **E2E** (Playwright on SVC-WEB + seeded backend): the demo happy paths.
- **ML evaluation:** offline metrics on held-out synthetic sets (A5 phishing, A6 YARA
  hit quality).
- **Security/isolation:** network-egress and no-execution assertions for L5; RBAC
  negative tests; secret-in-repo scan.
- **Performance:** API p95, SIEM search latency, memory-budget check.

## 2. Test case catalogue (P0/P1 — matches RTM)

| TC | Verifies | Type | Pass criterion |
|----|----------|------|----------------|
| TC-001 | FR-001 API + OpenAPI | int | `/openapi.json` valid; routes respond |
| TC-002 | FR-002 auth | int | valid login→token; bad creds→401 |
| TC-003 | FR-003 RBAC | unit/int | viewer blocked from admin routes (403) |
| TC-004 | FR-004 persistence | int | entity CRUD survives restart |
| TC-005 | FR-005 async jobs | int | job enqueued→completes→result retrievable |
| TC-006 | FR-006 health | int | `/healthz`,`/readyz` green per service |
| TC-007 | FR-007 audit | int | user+agent actions appear in audit log |
| TC-010 | FR-010 ingest | int | raw event→normalized stored |
| TC-011 | FR-011 search | int | query returns indexed events <5 s / 7-day |
| TC-012 | FR-012 rules | int | matching event raises expected alert |
| TC-013 | FR-013 incidents | int | related alerts group into one incident |
| TC-014 | FR-014 dashboards | e2e | ATT&CK/volume panels render from data |
| TC-020 | FR-020 A1 routing | int | item routed to correct agent; summary aggregated |
| TC-021 | FR-021 contract | unit | each agent returns valid AgentFinding |
| TC-022 | FR-022 det+LLM | int | verdict from analyzer; rationale from LLM |
| TC-023 | FR-023 A5 | ml/int | precision/recall ≥ targets on held-out set |
| TC-024 | FR-024 A6 static | int | hashes/strings/YARA produced; no execution |
| TC-025 | FR-025 A4 triage | int | alert enriched + severity + next action |
| TC-028 | FR-028 explainability | int | finding stores features+rationale+evidence |
| TC-029 | FR-029 LLM gateway | unit/int | prompts sanitized; no PII/secret leaves |
| TC-040 | FR-040 L3 loop | e2e | synthetic log→alert→triage end-to-end |
| TC-041 | FR-041 L4 corpus | int | labelled synthetic corpus generated |
| TC-042 | FR-042 L5 isolation | sec | artifact stored isolated; no egress/exec |
| TC-045 | FR-045 twin | int | twin assets drive coherent telemetry |
| TC-050 | FR-050 dashboard | e2e | health/labs/alerts render |
| TC-051 | FR-051 search UI | e2e | UI search returns SIEM results |
| TC-052 | FR-052 agent console | e2e | submit item→see finding+rationale |
| TC-090 | NFR-001 budget | perf | Core profile steady-state ≤ ~12 GiB |
| TC-091 | NFR-002 isolation | sec | L5 network has no route out |
| TC-092 | NFR-003 secrets | sec | secret scanner finds nothing committed |
| TC-093 | NFR-005 latency | perf | agent finding < 30 s |

## 3. ML evaluation targets (initial, revisit with data)

| Agent | Metric | Initial target |
|-------|--------|----------------|
| A5 phishing | precision / recall | ≥ 0.90 / ≥ 0.85 on held-out synthetic |
| A5 phishing | false-positive rate | ≤ 0.05 |
| A6 static | YARA/heuristic signal | ≥ 0.95 hit on known-pattern fixtures, 0 exec |

Targets are set against **synthetic** data and are directional; they are re-baselined
once real generators exist (recorded in TEST_RESULTS).

## 4. CI & tooling (Phase 01+)

- Lint/format/type: ruff + mypy (Python), eslint + tsc (TS).
- Test: pytest (+coverage), vitest, Playwright.
- Security: dependency audit + secret scan on every push.
- Gate: P0 RTM tests must be green to close a phase.

## 5. Definition of Done (per feature)
Code + unit/integration test (mapped TC) + docs updated + lint/type clean + RTM/
TEST_RESULTS updated + no secret committed.
