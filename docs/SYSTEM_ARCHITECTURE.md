# SYSTEM_ARCHITECTURE.md

**Phase:** 00 · **Date:** 2026-12-23 · **Status:** Draft for approval

All component IDs follow `CLAUDE.md` §2. This document is the architectural
reference; data model lives in `DATABASE_DESIGN.md`, contracts in `API_SPECIFICATIONS.md`,
agents in `AGENT_SPECIFICATIONS.md`, labs in `LAB_SPECIFICATIONS.md`.

## 1. Architectural principles

1. **Single-node, container-first.** One workstation; Docker Compose orchestrates
   everything. No Kubernetes (NFR-001).
2. **Defensive-only, isolated labs.** Labs sit on dedicated Docker networks; L5 has
   no egress (NFR-002).
3. **CPU-only ML, API-only LLM.** No local models (HARDWARE §3).
4. **Deterministic core + LLM explanation.** Agents never rely on the LLM for ground
   truth; the LLM explains and summarizes deterministic analysis (FR-022).
5. **One normalized event bus.** All labs speak one event schema into SVC-SIEM (FR-010).
6. **Budget-aware.** Heavy consumers are mutually exclusive (see §6).

## 2. C4 Level 1 — System context

```mermaid
graph TB
    User["👤 Analyst / Owner"]
    subgraph CS["CyberSentinel AI (single workstation)"]
        WEB["SVC-WEB<br/>Enterprise Dashboard"]
        API["SVC-API<br/>FastAPI"]
        AGENTS["A1–A6<br/>AI Agents"]
        SIEM["SVC-SIEM<br/>Centralized SIEM"]
        LABS["L1–L5 Labs + SVC-TWIN"]
    end
    Claude["Anthropic Claude API<br/>(SVC-LLM egress)"]

    User -->|HTTPS| WEB
    WEB -->|REST /api/v1| API
    API --> AGENTS
    API --> SIEM
    LABS -->|events| SIEM
    AGENTS -->|prompts| Claude
    AGENTS --> SIEM
    SVC_TWIN_note["Only SVC-LLM may reach the internet.<br/>L5 has no egress."]:::note
    classDef note fill:#fff3cd,stroke:#e0a800,color:#533f03;
```

## 3. C4 Level 2 — Container diagram

```mermaid
graph TB
    subgraph edge["Edge"]
        WEB["SVC-WEB (React/TS, served static)"]
    end
    subgraph app["Application"]
        API["SVC-API (FastAPI)"]
        QUEUE["SVC-QUEUE (Redis + workers)"]
        LLM["SVC-LLM gateway"]
        RT["Agent runtime (A1–A6)"]
    end
    subgraph data["Data"]
        DB[("SVC-DB PostgreSQL")]
        SIEM[("SVC-SIEM store + search")]
    end
    subgraph labnet["Lab networks (isolated)"]
        L1["L1 AD"]; L2["L2 Web/WAF"]; L3["L3 SIEM/SOC"]
        L4["L4 Phishing"]; L5["L5 Malware (no egress)"]
        TWIN["SVC-TWIN"]
    end

    WEB --> API
    API --> DB
    API --> QUEUE
    API --> SIEM
    QUEUE --> RT
    RT --> LLM
    RT --> DB
    RT --> SIEM
    L1 --> SIEM; L2 --> SIEM; L3 --> SIEM; L4 --> SIEM; L5 --> SIEM
    TWIN --> L1 & L2 & L3 & L4
    LLM -->|egress| CLD["Claude API"]
```

## 4. Module dependency graph

```mermaid
graph LR
    web[frontend] --> api[backend/api]
    api --> svc[backend/services]
    api --> sch[backend/schemas]
    svc --> db[database]
    svc --> queue[backend/queue]
    svc --> siem[siem client]
    queue --> agentrt[agents/runtime]
    agentrt --> a1[commander A1]
    a1 --> a2[identity A2]
    a1 --> a3[web A3]
    a1 --> a4[soc A4]
    a1 --> a5[phishing A5]
    a1 --> a6[malware A6]
    a2 & a3 & a4 & a5 & a6 --> llm[SVC-LLM]
    a2 & a3 & a4 & a5 & a6 --> det[detection_rules + ML]
    labs[labs L1-L5] --> ingest[siem ingest]
    twin[digital_twin] --> labs
    synth[synthetic_data] --> labs
```

**Dependency rule:** arrows point toward dependencies; no cycles. The agent layer
depends on SVC-LLM and detection_rules but never the reverse. Labs depend on
synthetic_data and SVC-TWIN, never on agents.

## 5. Request / data flows

### 5.1 Telemetry ingest (FR-010/011/012)
```mermaid
sequenceDiagram
    participant Lab as Lab (L1-L5)
    participant ING as SIEM Ingest
    participant NORM as Normalizer
    participant STORE as SIEM Store
    participant RULE as Rule Engine
    participant DB as SVC-DB
    Lab->>ING: raw event (source format)
    ING->>NORM: validate + map to normalized schema
    NORM->>STORE: index event
    NORM->>RULE: evaluate detection rules
    RULE-->>DB: write Alert (if match)
    RULE-->>DB: correlate into Incident (FR-013)
```

### 5.2 Agent analysis (FR-020..029)
```mermaid
sequenceDiagram
    participant UI as SVC-WEB
    participant API as SVC-API
    participant Q as SVC-QUEUE
    participant A1 as A1 Commander
    participant AX as Specialist A2-A6
    participant DET as Analyzer (rules/ML)
    participant LLM as SVC-LLM
    participant DB as SVC-DB
    UI->>API: submit item (email/url/artifact/alert)
    API->>Q: enqueue analysis job
    Q->>A1: dispatch
    A1->>AX: route by type
    AX->>DET: deterministic analysis (CPU)
    DET-->>AX: features, rule hits, score
    AX->>LLM: explain(features, context)
    LLM-->>AX: rationale (no PII/secrets)
    AX-->>DB: persist Finding (score, rationale, evidence)
    A1-->>API: aggregated result
    API-->>UI: finding + explanation
```

## 6. Resource budget & operating modes

To respect NFR-001, the platform defines **operating profiles**. Only one heavy
profile is active at a time (enforced operationally; see KI-001).

| Profile | Active heavy services | Use |
|---------|-----------------------|-----|
| **Core** (default) | SIEM store + API + DB + agents | day-to-day, demos, L1–L4 |
| **Detonation** | API + DB + L5 VM; SIEM store scaled down / paused ingest | L5 dynamic analysis (P2) |

Steady-state Core target: **≤ ~12 GiB RAM / 4 cores** (see HARDWARE §4). If the
OpenSearch footprint proves too large, ADR-0007 fallback (lightweight log store on
PostgreSQL + FTS, or a single small log engine) is adopted.

## 7. Deployment topology

```mermaid
graph TB
    subgraph host["Ubuntu 24.04 host"]
        subgraph net_app["docker net: app"]
            API; DB[(Postgres)]; REDIS[(Redis)]; SIEM[(SIEM)]; WEBC[web]
        end
        subgraph net_lab["docker net: labs"]
            L1;L2;L3;L4;TWIN
        end
        subgraph net_iso["docker net: isolated (no gateway)"]
            L5
        end
    end
    net_lab -. events only .-> SIEM
    net_iso -. one-way artifact drop .-> API
```

- Networks separated; L5 on a gateway-less network (no outbound). Cross-network flow
  is restricted to the event/artifact paths only.
- Secrets provided via env files (git-ignored); see `infrastructure/` templates.

## 8. Cross-cutting concerns

- **AuthN/Z:** JWT sessions, RBAC roles `admin/analyst/viewer` (FR-002/003).
- **Observability:** every service exposes `/healthz`, `/readyz`, structured JSON
  logs, basic counters (NFR-007).
- **Config:** 12-factor env config in `configs/` + `infrastructure/`.
- **Audit:** user and agent actions recorded (FR-007).

## 9. Technology decisions (summary; full ADRs in DECISION_LOG)

| Area | Decision | ADR |
|------|----------|-----|
| Orchestration | Docker Compose, single node | ADR-0001 |
| Backend | FastAPI (async, typed, OpenAPI) | ADR-0002 |
| Datastore | PostgreSQL 16 | ADR-0003 |
| Agent model | deterministic core + LLM explanation | ADR-0004 |
| LLM | Anthropic Claude API via SVC-LLM | ADR-0005 |
| Frontend | React + TS + Vite | ADR-0006 |
| SIEM store | OpenSearch single-node, PG-FTS fallback | ADR-0007 |
| L5 isolation | containers for MVP, KVM detonation P2 | ADR-0008 |
