# DEMONSTRATION_PLAN.md

**Phase:** 00 · **Date:** 2026-12-23 · **Status:** Draft for approval

How the MVP will be demonstrated (for the final-year evaluation / Phase 10). The demo
runs entirely on the workstation, on synthetic data, from the enterprise dashboard.

## 1. Demo thesis (one sentence)

*"A synthetic enterprise generates realistic telemetry across five isolated labs;
CyberSentinel's SIEM detects threats and its AI agents triage, classify and explain
them — end to end, on a single laptop, with every verdict auditable."*

## 2. Pre-demo checklist

- `docker compose up` → all services green (`/readyz`).
- Core operating profile active; L5 in static mode; memory under budget (TC-090).
- Twin seeded (users/hosts/services); detection rules + synthetic generators loaded.
- Demo user accounts for each role (`admin/analyst/viewer`).
- All P0 RTM tests green (TEST_RESULTS).

## 3. Scripted storyline (≈15 min)

```mermaid
sequenceDiagram
    participant Twin as SVC-TWIN
    participant L4 as L4 Phishing
    participant L1 as L1 AD
    participant SIEM as SVC-SIEM
    participant A as Agents (A1,A4,A5,A2)
    participant UI as Dashboard
    Twin->>L4: user "alice" receives synthetic phishing
    L4->>A: A5 classifies email → phishing (explained)
    L4->>SIEM: email event
    Twin->>L1: alice credential used off-hours (synthetic)
    L1->>SIEM: suspicious logon events
    SIEM->>SIEM: rules raise alerts → incident
    SIEM->>A: A4 triages alert; A1 aggregates
    A->>UI: finding + rationale + ATT&CK mapping
    UI->>UI: analyst reviews incident timeline
```

## 4. Demo segments

| # | Segment | Shows | Requirement |
|---|---------|-------|-------------|
| 1 | Platform overview | dashboard, labs status, health | FR-050 |
| 2 | Phishing detection | submit synthetic email → A5 verdict + explanation | FR-023,052 |
| 3 | SOC loop | synthetic logs → alert → A4 triage note | FR-040,025 |
| 4 | Malware static | drop artifact → A6 hashes/strings/YARA, no execution | FR-024,042 |
| 5 | Incident & ATT&CK | correlated incident timeline + technique map | FR-013,054 |
| 6 | Orchestration | one request routed across agents → single summary | FR-020 |
| 7 | Trust & safety | show audit log, LLM-call log, L5 isolation, synthetic-only | FR-007,029,NFR-002 |

## 5. Fallbacks (resilience during the demo)

- LLM unavailable → agents still return deterministic verdicts (degraded rationale)
  — this is a *feature* to highlight (ADR-0004).
- Memory pressure → run segments sequentially; keep L5 static; pause heavy ingest.
- Pre-recorded GIF/screens of each segment as a backup if live services stall.

## 6. Evaluator talking points

- Why deterministic-core + LLM-explanation (trust, reproducibility, injection safety).
- Why synthetic-only and isolated (ethics, legality, safety).
- How it fits modest hardware (operating profiles, CPU-ML, API-LLM).
- Traceability: pick any feature → RTM → test → passing result.

## 7. Artifacts to have ready

Architecture diagram (SYSTEM_ARCHITECTURE), RTM (SOFTWARE_REQUIREMENTS), a short demo
video/GIF, and the TEST_RESULTS summary showing P0 green.
