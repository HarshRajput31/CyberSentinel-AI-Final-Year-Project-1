# DIAGRAMS.md — CyberSentinel AI

Use-case, data-flow, entity-relationship and sequence diagrams (Mermaid). The C4
context/container **architecture diagrams** are in `docs/SYSTEM_ARCHITECTURE.md`; lab/agent
flow diagrams are in `docs/LAB_SPECIFICATIONS.md` and `docs/AGENT_SPECIFICATIONS.md`.

## 1. Use-case diagram

```mermaid
graph TB
    viewer([Viewer]):::a
    analyst([Analyst]):::a
    admin([Admin]):::a

    subgraph CyberSentinel AI
      UC1((View dashboards / reports))
      UC2((Run lab scan))
      UC3((Triage alert · A4))
      UC4((Run cross-lab sweep · A1))
      UC5((Replay twin scenario))
      UC6((Generate / export report))
      UC7((Manage users · SIEM generate · twin seed/reset))
      UC8((Investigate unified incident))
    end

    viewer --> UC1 & UC8
    analyst --> UC1 & UC2 & UC3 & UC4 & UC5 & UC6 & UC8
    admin --> UC1 & UC2 & UC3 & UC4 & UC5 & UC6 & UC7 & UC8
    classDef a fill:#dff,stroke:#088;
```

## 2. Data-flow diagram (level 1)

```mermaid
graph LR
    GEN[Synthetic generators / twin scenarios] -->|raw records| ING[SIEM ingest<br/>parse+normalize+dedup]
    ING -->|events| EVDB[(events)]
    EVDB --> DET[Detection engine<br/>Sigma-subset rules]
    DET -->|alerts| ALDB[(alerts)]
    ALDB --> COR[Correlation<br/>by entity key]
    COR -->|incidents| INCDB[(incidents)]
    LABS[L1/L2/L4/L5 scans] -->|findings + siem bridge| EVDB
    LABS --> FND[(lab findings)]
    AG[A1–A6 agents] -->|read labs/alerts| ALDB & FND
    AG -->|AgentFinding + evidence| AFDB[(agent_findings)]
    INCDB & AFDB & FND --> REP[Reporting / validation]
    REP --> UI[Dashboard / exports]
```

## 3. Entity-relationship diagram (core)

```mermaid
erDiagram
    USERS ||--o{ AUDIT_LOG : performs
    EVENTS ||--o{ ALERTS : triggers
    ALERTS }o--o| INCIDENTS : grouped_into
    INCIDENTS ||--o{ CASE_NOTES : has
    INCIDENTS ||--o{ AGENT_FINDINGS : documented_by
    ALERTS ||--o{ AGENT_FINDINGS : triaged_by
    TWIN_EMPLOYEES ||--o{ TWIN_ASSETS : owns
    TWIN_SCENARIO_RUNS }o--o| INCIDENTS : produces
    SCAN_RUNS ||--o{ FINDINGS : produces
    SCAN_RUNS ||--o{ REMEDIATION_ITEMS : reconciles
    AGENT_RUNS ||--o{ AGENT_FINDINGS : aggregates
    REPORT_RUNS }o--|| USERS : created_by

    USERS { uuid id string username enum role }
    EVENTS { uuid id string source_type string action timestamp event_time }
    ALERTS { uuid id string rule_slug string severity string status uuid incident_id }
    INCIDENTS { uuid id int seq string severity string status string correlation_key }
    AGENT_FINDINGS { uuid id string agent_id string verdict float confidence jsonb evidence }
    TWIN_SCENARIO_RUNS { uuid id string scenario_id uuid primary_incident_id }
    REPORT_RUNS { uuid id string report_type string release_status }
```
*(SCAN_RUNS / FINDINGS / REMEDIATION_ITEMS are per-lab: `phish_*`, `mal_*`, `web_*`, `identity_*`.)*

## 4. Sequence diagram — cross-lab unified incident (flagship demo)

```mermaid
sequenceDiagram
    actor Analyst
    participant Twin as SVC-TWIN
    participant SIEM
    participant Corr as Correlation
    participant A1 as Commander (A1)
    participant Ax as Specialists A2–A6

    Analyst->>Twin: replay scenario CSE-SCN-01 (events)
    Twin->>SIEM: inject email+identity+web+file+cloud events (shared attacker IP)
    SIEM->>SIEM: parse → normalize → dedup → detect (Sigma)
    SIEM->>Corr: new alerts
    Corr-->>Twin: ONE incident (key ip:203.0.113.66) across 6 sources
    Analyst->>A1: run cross-lab sweep
    A1->>Ax: dispatch (isolated, time-bounded)
    Ax-->>A1: AgentFindings (verdict + evidence + rationale)
    A1-->>Analyst: aggregated findings + cross-lab correlation + ranked summary
    Analyst->>SIEM: open unified incident → evidence-referenced investigation report
```

## 5. Sequence diagram — A4 alert triage

```mermaid
sequenceDiagram
    participant A4 as SOC Agent (A4)
    participant SIEM
    participant LLM as SVC-LLM (offline by default)
    A4->>SIEM: read new alert + enrich (stored events only)
    A4->>A4: deterministic verdict/severity/confidence + de-duplicate
    A4->>LLM: explain(facts)  %% redacted; metadata-only logging
    LLM-->>A4: rationale (template offline / Claude if enabled)
    A4->>SIEM: persist AgentFinding, alert→triaged, case note on incident
```
