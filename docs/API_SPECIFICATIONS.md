# API_SPECIFICATIONS.md

**Phase:** 00 · **Date:** 2026-12-23 · **Status:** Draft for approval

SVC-API is a FastAPI service exposing `/api/v1`. All responses are JSON; OpenAPI is
auto-generated (FR-001). Auth via Bearer JWT (FR-002); RBAC per endpoint (FR-003).
This document is the **contract**; no implementation exists in Phase 00.

## 1. Conventions

- Base path `/api/v1`. Content type `application/json`.
- Auth: `Authorization: Bearer <jwt>`. Roles: `admin > analyst > viewer`.
- Errors: RFC-9457 problem+json shape `{type,title,status,detail,instance}`.
- Pagination: `?limit=&cursor=`; list responses `{items:[],next_cursor}`.
- Time: ISO-8601 UTC. IDs: UUID unless a canonical id (`L1..L5`,`A1..A6`).
- Long operations return `202 Accepted` + `{job_id}`; poll `/jobs/{id}` (FR-005).

## 2. Endpoint catalogue

### Auth & system
| Method | Path | Role | Req → Resp |
|--------|------|------|-----------|
| POST | `/auth/login` | public | `{username,password}` → `{access_token,role}` (FR-002) |
| POST | `/auth/logout` | any | — → `204` |
| GET | `/healthz` | public | → `{status:"ok"}` (FR-006) |
| GET | `/readyz` | public | → dependency readiness map |
| GET | `/me` | any | → current user |

### Labs & platform
| Method | Path | Role | Purpose |
|--------|------|------|---------|
| GET | `/labs` | viewer | list L1–L5 + status (FR-050/053) |
| GET | `/labs/{lab_id}` | viewer | lab detail + recent telemetry refs |
| POST | `/labs/{lab_id}/actions/{action}` | analyst | start/stop/seed a lab |
| GET | `/platform/status` | viewer | aggregate health (profiles, resource mode) |

### SIEM: events, rules, alerts, incidents (Phase 03 — implemented)
| Method | Path | Role | Purpose |
|--------|------|------|---------|
| GET | `/events` | viewer | search: `?q=&source_type=&category=&host=&user=&source_ip=&outcome=&from_time=&to_time=&limit=&offset=` (FR-011). `q` is **token-based** full-text (KI-014). |
| GET | `/events/facets` | viewer | counts by source and category |
| GET | `/events/{id}` | viewer | single event |
| GET | `/rules` | viewer | list detection rules (`?enabled=`) (FR-012) |
| GET | `/rules/{rule_id}` | viewer | rule detail |
| POST | `/rules/sync` | admin | re-sync rules from `detection_rules/sigma/*.yml` |
| PATCH | `/rules/{uuid}/toggle` | admin | enable/disable a rule |
| GET | `/alerts` | viewer | `?status=&severity=&rule_slug=&source_ip=&include_false_positives=&limit=&offset=` |
| GET | `/alerts/{id}` | viewer | alert detail |
| PATCH | `/alerts/{id}` | analyst | set status (`new/triaged/closed/false_positive`) |
| POST | `/alerts/false-positives` | analyst | create a suppression rule (false-positive mgmt) |
| GET | `/incidents` | viewer | list (`?status=&severity=`) (FR-013) |
| GET | `/incidents/{id}` | viewer | incident + alerts + notes + **timeline** |
| PATCH | `/incidents/{id}` | analyst | status / assignee / severity |
| POST | `/incidents/{id}/notes` | analyst | add a case note |

### SIEM analytics & operations (Phase 03)
| Method | Path | Role | Purpose |
|--------|------|------|---------|
| GET | `/siem/stats` | viewer | headline counts (events/alerts/incidents/rules) |
| GET | `/siem/coverage` | viewer | MITRE ATT&CK detection coverage |
| GET | `/siem/posture` | viewer | posture score (transparent heuristic) |
| GET | `/siem/ioc?type=ip\|url\|domain&value=` | viewer | passive IOC analysis over **stored** events (no external scanning) |
| POST | `/siem/correlate` | analyst | run alert→incident correlation |
| POST | `/siem/detect` | analyst | run detection over all events |
| POST | `/siem/generate` | admin | generate synthetic logs + run pipeline (synthetic only) |

### Web Application Security & WAF Defense (L2 / SVC-WEBSEC, Phase 04 — implemented)
All scans analyze a synthetic application profile + synthetic HTTP transactions. No
external targets are contacted; no exploitation.
| Method | Path | Role | Purpose |
|--------|------|------|---------|
| GET | `/websec/dashboard` | viewer | latest scan-run summary (posture, header/TLS grades, WAF, errors) + remediation counts |
| GET | `/websec/runs` | viewer | list scan runs |
| GET | `/websec/runs/{id}` | viewer | one scan run with full metrics |
| GET | `/websec/runs/{id}/transactions?attacks_only=` | viewer | HTTP transactions for a run (paginated) |
| GET | `/websec/runs/{id}/endpoints` | viewer | derived API inventory |
| GET | `/websec/runs/{id}/findings?severity=&finding_type=` | viewer | findings (most-severe first) |
| GET | `/websec/runs/{id}/masking` | viewer | PII masking test-case results |
| GET | `/websec/remediation?status=` | viewer | cross-scan remediation items + status counts |
| PATCH | `/websec/remediation/{id}` | analyst | set remediation status/owner/notes |
| GET | `/websec/compare?baseline_id=&candidate_id=` | viewer | before/after remediation report (resolved/introduced/remaining, score Δ) |
| GET | `/websec/regression?baseline_id=&candidate_id=` | viewer | security regression check (findings new vs baseline) |
| POST | `/websec/scan` | analyst | run a scan over synthetic data (`variant=baseline\|remediated`, `scale`, `forward_siem`) |

Notes: WAF effectiveness (precision/recall/FPR), posture score and masking pass-rate are
documented **heuristics over labelled synthetic traffic** (KI-016/017/018); ModSecurity/CRS
is not run live (ADR-0017). Scans forward web traffic into SVC-SIEM (ADR-0018).

### Active Directory Security & Defense (L1 / SVC-IDENTITY, Phase 05 — implemented)
Scans analyze a synthetic AD inventory + synthetic/prerecorded Windows/Sysmon events. No
real directory is contacted; no offensive technique (credential theft, privilege
escalation, lateral movement) is implemented.
| Method | Path | Role | Purpose |
|--------|------|------|---------|
| GET | `/identity/dashboard` | viewer | latest scan-run summary (posture, inventory, auth activity, risk) + remediation counts |
| GET | `/identity/runs` | viewer | list scan runs |
| GET | `/identity/runs/{id}` | viewer | one scan run with full metrics |
| GET | `/identity/runs/{id}/users?privileged_only=` | viewer | AD user inventory snapshot (risk-ranked) |
| GET | `/identity/runs/{id}/groups` | viewer | AD group inventory (privileged first) |
| GET | `/identity/runs/{id}/findings?severity=&finding_type=` | viewer | findings (most-severe first) |
| GET | `/identity/runs/{id}/timeline?entity=` | viewer | identity incident timeline for a user/host |
| GET | `/identity/remediation?status=` | viewer | cross-scan remediation items + status counts |
| PATCH | `/identity/remediation/{id}` | analyst | set remediation status/owner/notes |
| GET | `/identity/compare?baseline_id=&candidate_id=` | viewer | before/after posture comparison |
| GET | `/identity/regression?baseline_id=&candidate_id=` | viewer | identity regression check |
| POST | `/identity/scan` | analyst | run a scan over synthetic data (`variant=baseline\|hardened`, `scale`, `forward_siem`) |

Notes: identity risk and domain posture are documented **heuristics** over the synthetic
domain (KI-019); L1 runs on synthetic + prerecorded data only — no Windows VM (ADR-0020,
KI-020). Scans forward Windows/Sysmon events into SVC-SIEM via shared asset identifiers
(ADR-0021).

### AI Phishing Detection (L4 / SVC-PHISH, Phase 06 — implemented)
| Method | Path | Role | Purpose |
|--------|------|------|---------|
| GET | `/phishing/dashboard` | viewer | latest scan summary (posture, LR/RF leaderboard, dataset quality) + remediation counts + drift monitoring |
| GET | `/phishing/runs` | viewer | list scan runs |
| GET | `/phishing/runs/{id}` | viewer | one scan run with full metrics |
| GET | `/phishing/runs/{id}/messages?predicted=&test_only=&limit=` | viewer | classified-message snapshot (risk-ranked) with explainable `top_features` |
| GET | `/phishing/runs/{id}/findings?severity=&finding_type=` | viewer | dataset/model findings (most-severe first) |
| GET | `/phishing/models?limit=` | viewer | model version registry with measured metrics |
| GET | `/phishing/remediation?status=` | viewer | cross-scan remediation items + status counts |
| PATCH | `/phishing/remediation/{id}` | analyst | set remediation status/owner/notes |
| GET | `/phishing/compare?baseline_id=&candidate_id=` | viewer | before/after comparison |
| GET | `/phishing/regression?baseline_id=&candidate_id=` | viewer | phishing regression check |
| POST | `/phishing/scan` | analyst | train + evaluate over synthetic data (`variant=baseline\|tuned`, `scale`, `forward_siem`) |
| POST | `/phishing/awareness` | analyst | **local-only** awareness-exercise simulation (no email sent) |

Notes: Logistic Regression is the explainable **classifier of record**; Random Forest is a
comparison baseline (ADR-0025). All metrics (accuracy, precision, recall, F1, ROC-AUC,
confusion matrix, FPR/FNR, train time, inference latency) are **measured** on a held-out,
leakage-controlled split and reported as-is — no target accuracy is assumed. The posture is
a documented **heuristic** over measured results (KI-024); the synthetic corpus is largely
separable, so metrics are optimistic vs real mail (KI-021). Data is synthetic-primary with
an opt-in local external corpus adapter (ADR-0022). Predicted-phishing/DMARC-failing messages
forward into SVC-SIEM via the `email` source (ADR-0024). **No email is ever sent** and no
credentials are collected.

### Static Malware Analysis (L5 / SVC-MALWARE, Phase 07 — implemented)
| Method | Path | Role | Purpose |
|--------|------|------|---------|
| GET | `/malware/dashboard` | viewer | latest scan summary (posture, verdict counts, analyzer coverage) + remediation counts |
| GET | `/malware/runs` | viewer | list scan runs |
| GET | `/malware/runs/{id}` | viewer | one scan run with full analysis metrics |
| GET | `/malware/runs/{id}/artifacts?verdict=&limit=` | viewer | analysed artifacts (risk-ranked) with hashes, metadata, explainable indicators |
| GET | `/malware/artifacts/{id}` | viewer | one artifact's full static report |
| GET | `/malware/runs/{id}/behavior?event_type=` | viewer | prerecorded process/registry/network evidence |
| GET | `/malware/runs/{id}/findings?severity=&finding_type=` | viewer | lab gap findings (most-severe first) |
| GET | `/malware/remediation?status=` | viewer | cross-scan remediation items + status counts |
| PATCH | `/malware/remediation/{id}` | analyst | set remediation status/owner/notes |
| GET | `/malware/compare?baseline_id=&candidate_id=` | viewer | before/after comparison |
| GET | `/malware/regression?baseline_id=&candidate_id=` | viewer | regression check |
| POST | `/malware/scan` | analyst | run static analyzers over the synthetic corpus (`variant=baseline\|full`, `scale`, `forward_siem`) |
| POST | `/malware/upload` | analyst | upload a single benign/test artifact (multipart) for static analysis; size-limited, stored non-executable |

Notes: **Static analysis only — no artifact is ever executed.** Verdicts are explainable (risk
= sum of named indicator weights). YARA matching uses `yara-python`; PE metadata uses `pefile`;
signature chains are parsed with `asn1crypto` as **metadata** (not cryptographically verified —
KI-027) (ADR-0026/0029). Suspicious/malicious verdicts forward into SVC-SIEM via a new `file`
source + 2 Sigma rules, and prerecorded behaviour via the `sysmon` source (ADR-0027). Artifact
**bytes are never persisted** to the DB nor committed; uploads are stored non-executable under
the git-ignored `reports/malware_samples/` and size-limited (ADR-0028). Posture is a documented
heuristic over analysis coverage (KI-029). The dynamic VM sandbox is a separate, future P2
capability (KI-030).

### Enterprise Digital Twin (SVC-TWIN, Phase 08 — implemented)
| Method | Path | Role | Purpose |
|--------|------|------|---------|
| GET | `/twin/overview` | viewer | enterprise summary (counts, departments, asset classifications, synthetic banner) |
| GET | `/twin/employees?department=&q=&limit=` | viewer | synthetic employees (filterable) |
| GET | `/twin/assets?asset_type=&classification=&q=&limit=` | viewer | asset inventory (filterable) |
| GET | `/twin/policies` | viewer | security policies |
| GET | `/twin/admins` | viewer | fictional admin accounts |
| GET | `/twin/graph` | viewer | visualization nodes/edges (departments ↔ employees ↔ assets ↔ segments) |
| GET | `/twin/scenarios` | viewer | prerecorded incident scenario catalog |
| GET | `/twin/scenario-runs?limit=` | viewer | replay history |
| GET | `/twin/scenario-runs/{id}` | viewer | run detail + the unified incident it produced |
| POST | `/twin/seed` | admin | seed the canonical synthetic enterprise (idempotent) |
| POST | `/twin/scenarios/{id}/replay` | admin | deterministic replay (`mode=events\|full`) |
| POST | `/twin/reset` | admin | remove scenario-injected events/alerts/incidents |

Notes: Everything is **synthetic** — CyberSentinel Enterprise on the reserved domain
`cybersentinel.test` (RFC-5737 IPs); **no real company data** (ADR-0030, KI-032). Scenario
replay injects prerecorded cross-source events through the normal SIEM ingest → detect →
correlate pipeline; because events share the attacker IP they correlate into **one incident**
spanning email + identity + web + file + cloud (ADR-0031). `mode=full` also triggers live
L4/L5 scans. Reset is precise (tracks the ids each run produced). The SIEM/phishing generators
are twin-aware via an optional shared cast (ADR-0032).

### A4 SOC Agent + SVC-LLM (Phase 09 — implemented)
| Method | Path | Role | Purpose |
|--------|------|------|---------|
| GET | `/soc/gateway` | viewer | SVC-LLM gateway status (backend offline/anthropic, model, redaction, active) |
| GET | `/soc/findings?verdict=&limit=` | viewer | A4 triage findings (newest first) |
| GET | `/soc/findings/{id}` | viewer | one finding |
| POST | `/soc/triage` | analyst | A4 triages one alert → persisted `AgentFinding`; alert→triaged + case note |
| POST | `/soc/triage-batch` | analyst | A4 triages up to `limit` new alerts |

Notes: the **deterministic core owns the decision** (verdict/confidence/severity/action +
de-duplication via stored-event enrichment, no external calls); **SVC-LLM only writes the
rationale** (FR-022). LLM access is solely through the gateway, which **redacts secrets/PII**,
caps prompt size and logs **metadata only** (FR-029). The Anthropic API is used only when
`llm_enabled` + `ANTHROPIC_API_KEY` are set (default model `claude-sonnet-5-6`); otherwise a
deterministic **offline** rationale is returned — no egress, no cost (ADR-0033/0034). Verdict/
severity are transparent heuristics (KI-037).

### Reporting & validation (Phase 10 — implemented)
| Method | Path | Role | Purpose |
|--------|------|------|---------|
| GET | `/reports/validation` | viewer | platform system-validation report (scorecard + posture + control matrix + release gate + ATT&CK + remediation) |
| GET | `/reports/scorecard` | viewer | MVP scorecard + security-posture scorecard + release gate |
| GET | `/reports/attack-coverage` | viewer | MITRE ATT&CK coverage |
| GET | `/reports/labs/{lab}` | viewer | per-lab report (L1–L5; posture + findings by severity) |
| GET | `/reports/agents/{agent_id}` | viewer | per-agent performance/validation report (A1–A6) |
| GET | `/reports/incidents/{id}` | viewer | incident investigation report with evidence references |
| GET | `/reports/runs?report_type=&limit=` | viewer | list generated (persisted) reports |
| GET | `/reports/runs/{id}` | viewer | a generated report's stored document |
| GET | `/reports/runs/{id}/export?fmt=md\|json` | viewer | export a generated report (audited) |
| POST | `/reports/generate` | analyst | generate + persist a report (platform/lab/agent/incident); exports MD+JSON |

Notes: every figure is computed from **live DB records** — no fabrication. Reports separate
synthetic data, confirmed findings and unresolved issues, use Critical/High/Medium/Low/
Informational severity, carry timestamps + unique ids, and are audited on write. The release
gate blocks only on unresolved **critical security** issues (ADR-0038); current status is
**cleared**. Generated exports go to the git-ignored `reports/generated/`. Reports dashboard is
print/PDF-ready. See `docs/VALIDATION_REPORT.md`.

### Agents (A1–A6)
| Method | Path | Role | Purpose |
|--------|------|------|---------|
| GET | `/agents` | viewer | list A1–A6 + version/status |
| POST | `/agents/analyze` | analyst | **generic entry (A1 routes)**; body below (FR-020/052) |
| POST | `/agents/{agent_id}/analyze` | analyst | force a specific agent |
| GET | `/findings` | viewer | `?agent=&item_type=&from=&to=` |
| GET | `/findings/{id}` | viewer | finding + rationale + evidence + llm meta |

`POST /agents/analyze` request:
```json
{ "item_type": "email|url|artifact|alert|incident",
  "payload": { "...": "type-specific (text/url/artifact_id/alert_id)" },
  "sync": false }
```
Response (`202`): `{ "job_id": "uuid" }` → poll `/jobs/{id}` → `AgentFinding` (see
AGENT_SPECIFICATIONS §1). `sync:true` allowed only for fast static/ML items.

### L4 phishing / L5 malware helpers
| Method | Path | Role | Purpose |
|--------|------|------|---------|
| POST | `/labs/L4/corpus/generate` | analyst | generate synthetic phishing/benign set (FR-041) |
| POST | `/labs/L5/artifacts` | analyst | upload artifact → `ARTIFACT` (multipart, isolated) (FR-042) |
| GET | `/labs/L5/artifacts/{sha256}` | viewer | artifact metadata (never raw bytes over API in MVP) |

### Digital twin & scenarios
| Method | Path | Role | Purpose |
|--------|------|------|---------|
| GET | `/twin/assets` | viewer | enterprise model (users/hosts/services/segments) (FR-045) |
| GET | `/scenarios` / `POST /scenarios/{id}/run` | analyst | list / run scripted scenario (FR-046, P2) |

### Jobs & audit
| Method | Path | Role | Purpose |
|--------|------|------|---------|
| GET | `/jobs/{id}` | viewer | async job status/result (FR-005) |
| GET | `/audit` | admin | audit log (FR-007) |

## 3. Normalized event schema (ingest, FR-010)

ECS-inspired minimal core; labs map their raw formats to this before `POST /events`.
```json
{
  "@timestamp": "2026-12-23T10:00:00Z",
  "event": { "category": "authentication|web|network|file|email",
             "action": "logon_failed", "outcome": "failure" },
  "source": { "ip": "10.0.0.5", "user": "alice" },
  "host": { "name": "WS-001" },
  "lab_id": "L1",
  "labels": { "scenario_run": "uuid|null" },
  "raw": { "...": "original fields preserved" }
}
```

## 4. Security of the API (NFR-003)

- JWT short-lived + refresh; bcrypt/argon2 password hashing.
- Per-role authorization enforced server-side on every route.
- Rate limiting on `/auth/login` and `/agents/analyze`.
- Input validation via Pydantic; artifact upload size-limited and quarantined.
- CORS locked to the dashboard origin; TLS required for any non-localhost exposure.

## 5. Versioning

Breaking changes bump the path version (`/api/v2`). Additive changes are allowed
within `v1`. OpenAPI JSON is published at `/api/v1/openapi.json`.
