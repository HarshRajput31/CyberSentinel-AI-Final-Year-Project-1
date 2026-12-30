# DATABASE_DESIGN.md

**Phase:** 00 · **Date:** 2026-12-23 · **Status:** Draft for approval

SVC-DB is **PostgreSQL 16** — the system of record for users, labs, agents, findings,
alerts and incidents. High-volume raw events live in **SVC-SIEM** (the search store),
not in PostgreSQL; PostgreSQL holds the *curated* security objects and references
events by id. This split keeps PostgreSQL small within the host budget (NFR-001).

## 1. Entity-relationship diagram

```mermaid
erDiagram
    USER ||--o{ AUDIT_LOG : performs
    USER ||--o{ FINDING : requests
    LAB ||--o{ EVENT_REF : emits
    LAB ||--o{ SCENARIO_RUN : hosts
    AGENT ||--o{ FINDING : produces
    ALERT ||--o{ FINDING : analyzed_by
    ALERT }o--|| DETECTION_RULE : raised_by
    ALERT ||--o{ INCIDENT_ALERT : grouped_in
    INCIDENT ||--o{ INCIDENT_ALERT : contains
    INCIDENT ||--o{ FINDING : summarized_by
    ARTIFACT ||--o{ FINDING : analyzed_by
    SCENARIO ||--o{ SCENARIO_RUN : instantiated_as
    TWIN_ASSET ||--o{ EVENT_REF : subject_of
    AGENT ||--o{ LLM_CALL : makes
    FINDING ||--o{ LLM_CALL : explained_by

    USER {
        uuid id PK
        text username UK
        text password_hash
        text role "admin|analyst|viewer"
        timestamptz created_at
    }
    LAB {
        text id PK "L1..L5"
        text name
        text status "up|down|degraded"
        jsonb config
    }
    AGENT {
        text id PK "A1..A6"
        text name
        text version
        jsonb config
    }
    DETECTION_RULE {
        uuid id PK
        text name
        text source "sigma|yara|waf|custom"
        text severity
        text attack_technique "Txxxx"
        jsonb definition
        bool enabled
    }
    ALERT {
        uuid id PK
        uuid rule_id FK
        text lab_id FK
        text severity
        text status "new|triaged|closed"
        timestamptz event_time
        jsonb event_refs "ids into SVC-SIEM"
        timestamptz created_at
    }
    INCIDENT {
        uuid id PK
        text title
        text severity
        text status "open|contained|closed"
        timestamptz opened_at
        timestamptz closed_at
    }
    INCIDENT_ALERT {
        uuid incident_id FK
        uuid alert_id FK
    }
    ARTIFACT {
        uuid id PK
        text sha256 UK
        text file_type
        bigint size_bytes
        text lab_id FK "L5"
        text storage_path "isolated, not in git"
        timestamptz submitted_at
    }
    FINDING {
        uuid id PK
        text agent_id FK
        uuid requested_by FK "USER"
        text item_type "email|url|artifact|alert|incident"
        text item_ref
        text verdict
        float confidence
        jsonb features
        text rationale
        text recommended_action
        jsonb evidence
        timestamptz created_at
    }
    LLM_CALL {
        uuid id PK
        uuid finding_id FK
        text model
        int prompt_tokens
        int completion_tokens
        bool cache_hit
        int latency_ms
        timestamptz created_at
    }
    SCENARIO {
        uuid id PK
        text name
        jsonb definition
    }
    SCENARIO_RUN {
        uuid id PK
        uuid scenario_id FK
        text lab_id FK
        text status
        timestamptz started_at
        timestamptz ended_at
    }
    TWIN_ASSET {
        uuid id PK
        text kind "user|host|service|segment"
        text name
        jsonb attributes
    }
    EVENT_REF {
        uuid id PK
        text lab_id FK
        uuid asset_id FK "TWIN_ASSET"
        text siem_event_id "id in SVC-SIEM"
        timestamptz event_time
    }
    AUDIT_LOG {
        uuid id PK
        uuid user_id FK
        text action
        jsonb detail
        timestamptz created_at
    }
```

> **Phase 03 update (ADR-0014):** the SIEM event store is now **PostgreSQL itself** —
> normalized events live in an `events` table with a generated `search_vector` tsvector
> (GIN-indexed) for full-text search, plus btree indexes for field filters. The earlier
> "events live only in an external engine" idea (OpenSearch) is deferred; `EVENT_REF`
> remains the model for twin-asset linkage. New Phase-03 tables: `events`,
> `detection_rules`, `alerts`, `incidents`, `case_notes`, `false_positive_rules`.

> **Phase 04 update (L2 / SVC-WEBSEC, ADR-0018):** the web-security lab persists its own
> domain (migration `0003`): `web_scan_runs` (one scan over a synthetic app profile, with
> posture score/grade and a `metrics` jsonb), `http_transactions` (analyzed requests,
> indexed by run/endpoint/status/src_ip/waf_decision), `web_api_endpoints` (derived API
> inventory per run), `web_findings` (defensive findings with severity, OWASP tag,
> `finding_key`, evidence jsonb), `web_masking_results` (PII masking test outcomes), and
> `web_remediation_items` (cross-scan remediation, unique on `finding_key`). Web traffic is
> *also* forwarded into the `events` table via the SIEM nginx/WAF parsers — one event store.

> **Phase 05 update (L1 / SVC-IDENTITY, ADR-0021):** the identity lab persists its own
> domain (migration `0004`): `identity_scan_runs` (posture score/grade + `metrics` jsonb),
> `ad_users` (inventory snapshot with risk score/band, indexed by scan/sam/privileged),
> `ad_groups` (membership snapshot), `identity_findings` (ATT&CK-tagged findings with a
> stable `finding_key`), and `identity_remediation_items` (cross-scan, unique on
> `finding_key`). Windows/Sysmon events are *also* forwarded into the shared `events` table
> via the SIEM parsers, correlated by host/user (shared asset identifiers).
>
> **Phase 06 update (L4 / SVC-PHISH, ADR-0024/0025):** the phishing lab persists its own
> domain (migration `0005`): `phish_scan_runs` (posture + best model + `metrics` jsonb
> carrying the LR/RF leaderboard and dataset quality), `phish_messages` (per-message
> classification snapshot: true/pred label, score, auth results, `in_test` flag, explainable
> `top_features`), `phish_model_versions` (model version registry with measured
> accuracy/precision/recall/F1/ROC-AUC/FPR/FNR, train time, inference latency, dataset hash,
> and the git-ignored blob path), `phish_findings` (ATT&CK-tagged dataset/model findings with
> a stable `finding_key`) and `phish_remediation_items` (cross-scan, unique on `finding_key`).
> Predicted-phishing/DMARC-failing messages are *also* forwarded into the shared `events`
> table via the SIEM `email` parser, correlated by recipient/sender domain.

> **Phase 07 update (L5 / SVC-MALWARE, ADR-0026..0029):** the static malware-analysis lab
> persists its own domain (migration `0006`): `mal_scan_runs` (posture + verdict counts +
> `analysis` jsonb carrying analyzer coverage and the posture method), `mal_artifacts`
> (per-artifact metadata ONLY — MD5/SHA-1/SHA-256, type, size, entropy, PE + signature
> metadata, IOCs, YARA matches, a strings sample, explainable `indicators` and verdict/risk;
> **never the raw bytes**), `mal_behavior_events` (prerecorded process/registry/network
> evidence), `mal_findings` (lab gap findings with a stable `finding_key`) and
> `mal_remediation_items` (cross-scan, unique on `finding_key`). Suspicious/malicious verdicts
> are forwarded into the shared `events` table via a new SIEM `file` parser, and prerecorded
> behaviour via the `sysmon` parser, for cross-lab correlation.

> **Phase 08 update (SVC-TWIN, ADR-0030..0032):** the enterprise digital twin persists its
> canonical, fully-synthetic cast (migration `0007`): `twin_employees` (100 employees, UPN/
> email on `cybersentinel.test`), `twin_assets` (workstations/servers/web-apps/cloud/email-infra
> with a business-critical classification), `twin_admin_accounts`, `twin_policies`, and
> `twin_scenario_runs` (each replay's exact event/alert/incident ids + the primary unified
> incident, so reset is precise). Scenario replays write into the shared `events`/`alerts`/
> `incidents` tables through the normal SIEM pipeline; because scenario events share the
> attacker IP, the existing correlation groups them into one cross-lab incident.

> **Phase 09 update (A4 SOC agent / SVC-LLM, ADR-0033/0034):** agent findings persist to
> `agent_findings` (migration `0008`): agent_id, item_type/item_ref, FKs to `alerts`/
> `incidents` (SET NULL), verdict, confidence, suggested_severity, `features` (signals that
> drove the deterministic decision), `rationale` (SVC-LLM or offline text), recommended_action,
> `evidence` and `model_meta` (LLM backend/model/tokens/latency). A4 triage also advances the
> alert to `triaged` and writes a `case_notes` row on the correlated incident. No raw LLM
> prompt/response or secrets are persisted or logged.

## 2. Key design decisions

- **Event storage (Phase 03):** normalized events are stored in PostgreSQL (`events`),
  deduplicated by a `UNIQUE(dedup_hash)` constraint (idempotent ingest), and searched
  via a generated `search_vector` GIN index. OpenSearch/Wazuh remain optional future
  integrations, not dependencies.
- **Web-security storage (Phase 04):** scan results are bounded synthetic data; HTTP
  transactions are stored per run and aggregated in SQL (no unbounded per-request growth).
  Remediation is keyed by a stable `finding_key` so the same finding is tracked across
  scans (open → resolved for before/after reports).
- **UUID primary keys** for security objects; **fixed string keys** (`L1..L5`,
  `A1..A6`) for labs/agents to match the canonical vocabulary.
- **`jsonb`** for flexible, evolving payloads (rule definitions, features, evidence,
  asset attributes) with typed columns for everything queried/filtered.
- **Artifacts:** only metadata + hash + isolated storage path in DB; the bytes live
  in L5's isolated workspace and are **never committed** (SECURITY_POLICY).
- **Auditability:** `AUDIT_LOG` + `LLM_CALL` give a full trail for FR-007/028/029.

## 3. Indexing & retention

| Table | Indexes | Retention |
|-------|---------|-----------|
| ALERT | `(event_time)`, `(status)`, `(rule_id)` | kept; closed alerts archivable |
| FINDING | `(created_at)`, `(item_type,item_ref)`, `(agent_id)` | kept |
| LLM_CALL | `(created_at)`, `(finding_id)` | kept (cost/eval) |
| EVENT_REF | `(event_time)`, `(lab_id)` | rolled with SIEM retention |
| SVC-SIEM events (external) | time-based indices | rollover within disk budget (FR-015) |

## 4. Migrations

- Tooling: **Alembic**. Per **ADR-0010**, migration scripts live under
  `backend/migrations/` (config `backend/alembic.ini`) so the backend Docker build
  context is self-contained; `database/` holds seeds and schema reference material.
  Seeds (labs L1–L5, agents A1–A6, default roles, baseline detection rules) will live
  in `database/seeds/` as those entities arrive in later phases.
- The Phase 01 initial migration (`0001_initial_core_schema`) creates `users`,
  `user_permissions` and `audit_logs` plus the `role`/`permission` enum types. It was
  validated on PostgreSQL 16 for upgrade → downgrade → re-upgrade.
- All migrations reviewed; no destructive migration without a backup note in
  DECISION_LOG. Backup/restore procedure: `scripts/backup.sh` / `scripts/restore.sh`.
