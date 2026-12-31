# DECISION_LOG.md

Append-only record of architectural decisions (ADRs). Newest decisions added at the
bottom. Format: context → decision → consequences. Do not rewrite history; supersede
with a new ADR.

---

### ADR-0001 — Single-node Docker Compose orchestration
- **Date:** 2026-12-23 · **Status:** Accepted
- **Context:** One workstation, 4 cores / 15 GiB RAM, no cluster. Kubernetes overhead
  is unjustified and will not fit the budget.
- **Decision:** Orchestrate all services with Docker + Compose v2 on a single node.
- **Consequences:** Simple ops and reproducible `up`. No HA/scaling — accepted for MVP;
  multi-node is P3.

### ADR-0002 — FastAPI for SVC-API
- **Date:** 2026-12-23 · **Status:** Accepted
- **Context:** Need typed, async, OpenAPI-first Python API; team is Python-centric.
- **Decision:** FastAPI + Pydantic + Uvicorn.
- **Consequences:** Auto OpenAPI (FR-001), async job handoff (FR-005), strong input
  validation (NFR-003). Ties backend to Python 3.12 (already installed).

### ADR-0003 — PostgreSQL as system of record
- **Date:** 2026-12-23 · **Status:** Accepted
- **Context:** Need relational integrity for users/alerts/findings/incidents; keep raw
  events out of PostgreSQL to control size.
- **Decision:** PostgreSQL 16 for curated objects; raw events referenced by id into
  SVC-SIEM.
- **Consequences:** Small, fast PostgreSQL; clear split of concerns (DATABASE_DESIGN).

### ADR-0004 — Deterministic core + LLM explanation for agents
- **Date:** 2026-12-23 · **Status:** Accepted
- **Context:** LLMs hallucinate and ingest attacker-controlled text (prompt injection,
  T8). Verdicts must be reproducible and defensible.
- **Decision:** Every agent verdict comes from deterministic rules/CPU-ML; the LLM only
  explains/recommends. Model output is never authoritative and never auto-executed.
- **Consequences:** Reproducible, auditable findings (FR-022/028); resilient if LLM is
  down; mitigates T8. Slightly more engineering than "LLM does everything."

### ADR-0005 — Anthropic Claude API as the only LLM, via SVC-LLM gateway
- **Date:** 2026-12-23 · **Status:** Accepted
- **Context:** No usable GPU (GT 710, no driver) — local LLM inference is infeasible.
- **Decision:** Use the Anthropic Claude API through a single server-side gateway with
  key management, sanitization, logging, caching and token budgets.
- **Consequences:** Only egress path in the system (THREAT_MODEL); cost must be bounded
  (NFR-011); keys never client-side (FR-029). Introduces an external dependency —
  agents degrade gracefully without it (ADR-0004).

### ADR-0006 — React + TypeScript + Vite for SVC-WEB
- **Date:** 2026-12-23 · **Status:** Accepted
- **Context:** Rich dashboard with search, consoles, incident views; Node 24 installed.
- **Decision:** React 18 + TypeScript + Vite; served as static assets in "prod."
- **Consequences:** Typed UI (NFR-008), fast dev loop; build-time memory only.

### ADR-0007 — SIEM store: OpenSearch single-node, PostgreSQL-FTS fallback
- **Date:** 2026-12-23 · **Status:** Proposed (decide in Phase 01/03)
- **Context:** SVC-SIEM is the heaviest steady service; OpenSearch can consume 2–4 GiB,
  threatening NFR-001 on a 15 GiB host.
- **Decision (proposed):** Default to OpenSearch single-node with tuned heap; if memory
  testing (TC-090) fails the Core budget, fall back to a lightweight log store
  (PostgreSQL full-text search or a small single-binary log engine).
- **Consequences:** Keeps a clear budget escape hatch (KI-002). Decision finalized with
  measurements, logged here as an amendment.

### ADR-0008 — L5 isolation: containers for MVP, KVM detonation deferred to P2
- **Date:** 2026-12-23 · **Status:** Accepted
- **Context:** VT-x and `/dev/kvm` exist but qemu/libvirt are not installed; RAM budget
  allows only one heavy VM at a time; dynamic detonation raises escape risk (T7).
- **Decision:** MVP L5 is **static analysis only** in gateway-less containers (no
  execution). Dynamic KVM detonation is designed now but built in P2 under the
  Detonation operating profile.
- **Consequences:** Safer, lighter MVP (FR-042, NFR-002); full behavioural analysis
  (FR-030/047) is future work (KI-003).

### ADR-0009 — Synthetic-data-only, defensive-only scope
- **Date:** 2026-12-23 · **Status:** Accepted
- **Context:** Academic/defensive project on the owner's machine; legal and ethical
  boundaries.
- **Decision:** All labs use synthetic data; no real targets, no real email, no malware
  egress (SECURITY_POLICY §2). Enforced in `.gitignore` and isolation controls.
- **Consequences:** Safe, lawful, reproducible; L4 "phishing simulation" means dataset
  generation, not phishing anyone.

### ADR-0010 — Alembic migrations and backend tests live under `backend/`
- **Date:** 2026-12-24 · **Status:** Accepted (Phase 01)
- **Context:** `DATABASE_DESIGN` originally placed migrations under `database/migrations`
  and `CLAUDE.md §5` places tests under top-level `tests/`. Keeping both inside the
  backend image's build context is simpler, keeps the Docker context self-contained
  and least-privilege, and lets `alembic`/`pytest` import the `app` package directly.
- **Decision:** Alembic lives at `backend/alembic.ini` + `backend/migrations/`; backend
  unit/integration tests live at `backend/tests/`. The top-level `tests/` directory is
  reserved for later cross-service end-to-end tests; `database/` keeps seeds and schema
  reference material.
- **Consequences:** Clean, cache-friendly Docker build (`context: ../backend`). Minor
  deviation from the original layout notes, reflected in `DATABASE_DESIGN.md §4`.

### ADR-0012 — Frontend architecture: router + providers + honest placeholders
- **Date:** 2026-12-25 · **Status:** Accepted (Phase 02)
- **Context:** The enterprise dashboard spans ~14 screens, but only auth, users, audit
  and platform-resources have real backends in Phase 02. The platform must never show
  fabricated security metrics (Phase 02 directive; CLAUDE.md §3.3).
- **Decision:** React Router v6 app shell (responsive sidebar + topbar); `ThemeProvider`
  (light/dark via `data-theme` + CSS variables) and `AuthProvider` (JWT in localStorage,
  `/auth/me` resolution) as context providers; `ProtectedRoute` enforces auth + minimum
  role client-side. Screens without a backend render an explicit "Planned / Unavailable /
  No data yet" state via a shared `PlannedPage`/`EmptyState` — never placeholder numbers.
  A canonical severity scale (critical→info) with dedicated color tokens is defined once.
- **Consequences:** Honest UI that matches real capability; client-side RBAC mirrors the
  server's (the server remains the enforcement point). Nav items carry a `status` so
  planned areas are visibly labelled.

### ADR-0013 — E2E tests mock the backend via route interception
- **Date:** 2026-12-25 · **Status:** Accepted (Phase 02)
- **Context:** Playwright tests for auth / navigation / access control must be
  deterministic and not depend on a running API or seeded data.
- **Decision:** Tests intercept `**/api/v1/**` and `**/healthz` with Playwright
  `page.route`, serving role-specific responses. Unit tests use Vitest + React Testing
  Library. Projects cover desktop (chromium) and mobile (Pixel 5) for responsiveness.
- **Consequences:** Fast, hermetic UI tests. Full-stack integration (real API) is covered
  by backend tests and will be added as cross-service e2e in a later phase.

### ADR-0011 — Sync SQLAlchemy 2.0 + psycopg3; argon2 + PyJWT; in-process rate limiting
- **Date:** 2026-12-24 · **Status:** Accepted (Phase 01)
- **Context:** The platform is single-node (ADR-0001). An async DB stack adds complexity
  without benefit at this scale; a shared rate-limit store (Redis) is not yet present.
- **Decision:** Use synchronous SQLAlchemy 2.0 with the `psycopg` (v3) driver, `argon2`
  password hashing, and `PyJWT` access/refresh tokens. Login rate limiting is an
  in-process sliding window for now.
- **Consequences:** Simpler, reliable migrations and tests. The in-process limiter does
  not share state across workers/restarts — acceptable for the single-node MVP; moving
  it to Redis is a later-phase item (see KNOWN_ISSUES KI-012).

### ADR-0014 — SIEM event store is PostgreSQL (resolves ADR-0007)
- **Date:** 2026-12-25 · **Status:** Accepted (Phase 03) · **Supersedes:** ADR-0007
- **Context:** ADR-0007 proposed OpenSearch single-node with a PostgreSQL-FTS fallback,
  gated on the memory budget (KI-002). OpenSearch's 2–4 GiB footprint is a real risk on
  the 15 GiB host, and the Phase-03 directive specifies PostgreSQL event storage.
- **Decision:** Store normalized events directly in PostgreSQL. Full-text search uses a
  generated `tsvector` column (`search_vector`) with a GIN index; filtering uses btree
  indexes on time/source/category/host/user/ip. OpenSearch and Wazuh remain **optional
  future integrations**, not MVP dependencies.
- **Consequences:** No extra heavy service; the Core profile stays well under budget
  (measured: full stack ≈ small). Search is token-based (see KI-014). At much larger
  event volumes a dedicated engine may be revisited (P2/P3).

### ADR-0015 — Sigma-SUBSET detection engine (no full Sigma compatibility claim)
- **Date:** 2026-12-25 · **Status:** Accepted (Phase 03)
- **Context:** Full Sigma is a large spec; implementing and validating all of it is out
  of scope. The directive says not to claim full Sigma compatibility unless validated.
- **Decision:** Implement a documented subset: equality, list-OR, and the
  `contains/startswith/endswith/re/gte/lte/gt/lt` field modifiers, with `and/or/not/()`
  and `all of them` / `any of them` conditions, evaluated by a safe recursive-descent
  parser (no `eval`). Rules live as YAML in `detection_rules/sigma/` and sync to the DB
  on startup. We explicitly do NOT advertise full Sigma compatibility (KI-013).
- **Consequences:** Deterministic, auditable detections; 25 rules validated against
  labelled synthetic data (recall/precision 1.0 on that set). Some real Sigma rules would
  need translation.

### ADR-0016 — Synthetic generator in the backend package; ground-truth labelling
- **Date:** 2026-12-25 · **Status:** Accepted (Phase 03)
- **Context:** The generator must be importable by the API, seed and tests; the repo
  layout also calls for `synthetic_data/`. Detection accuracy needs ground truth.
- **Decision:** Core generators live in `app/siem/synthetic.py` (importable everywhere);
  `synthetic_data/` holds prerecorded fixture samples and documentation. Malicious
  records carry `raw["_gt"] = <rule_id>` so accuracy (recall/precision/FPR) is measurable.
  All data is synthetic; no real logs, PII or infrastructure (SECURITY_POLICY).
- **Consequences:** One source of truth for generation; reproducible (seeded); honest,
  measurable detection metrics on labelled synthetic data.

### ADR-0017 — Nginx / ModSecurity / OWASP CRS are OPTIONAL local components (L2)
- **Date:** 2026-12-25 · **Status:** Accepted (Phase 04)
- **Context:** The Phase-04 (L2) directive asks to *evaluate* Nginx, ModSecurity and the
  OWASP Core Rule Set as optional local components. Running ModSecurity + CRS live adds a
  web-server + rule-engine footprint and operational complexity on the 15 GiB host, and
  the lab's purpose is defensive *monitoring/analysis*, not standing up a live WAF.
- **Decision:** The web-security lab (SVC-WEBSEC) analyzes **synthetic WAF decision
  fixtures** that model CRS-style rule ids and verdicts (allow/log/block); it does **not**
  run ModSecurity/CRS/Nginx. A live local ModSecurity+CRS container remains an **optional,
  opt-in** component for a later phase (mirrors the Wazuh/OpenSearch deferral, ADR-0014).
- **Consequences:** No extra heavy service; the lab is fully reproducible from committed
  fixtures. WAF effectiveness (precision/recall/FPR) is reported **on labelled synthetic
  traffic only** (KI-018), not as a real CRS efficacy claim.

### ADR-0018 — Web-security lab integrates with the central SIEM (no parallel store)
- **Date:** 2026-12-25 · **Status:** Accepted (Phase 04)
- **Context:** The directive requires integrating all lab events into the central SIEM.
  The lab also needs its own domain objects (scan runs, findings, API inventory,
  masking results, remediation) that do not fit the generic event schema.
- **Decision:** Web traffic is forwarded into SVC-SIEM via the existing **nginx (text)**
  and **WAF (structured)** source parsers (`app/websec/siem_bridge.py`), so it appears in
  the Event Explorer and triggers the existing `nginx_*` / `waf_*` detection rules. The
  lab's own results persist in dedicated tables (`web_scan_runs`, `http_transactions`,
  `web_api_endpoints`, `web_findings`, `web_masking_results`, `web_remediation_items`).
- **Consequences:** One event store (no duplication); the lab reuses detection/correlation
  for free, and keeps a focused domain model for web-specific analysis and remediation.

### ADR-0019 — Owner phase sequencing overrides the roadmap's internal numbering
- **Date:** 2026-12-25 · **Status:** Accepted (Phase 04)
- **Context:** `DEVELOPMENT_ROADMAP.md` numbered an internal "Phase 04" as the SOC triage
  loop; the owner's directive sequence makes **Phase 04 = L2 Web Application Security &
  WAF Defense**. Owner directives drive delivery order (CLAUDE.md §3.1).
- **Decision:** Follow the owner's directive numbering. The roadmap's capability clusters
  still stand; only their delivery order is owner-driven. This phase delivers L2/A3 ahead
  of the roadmap's A4 triage-loop cluster.
- **Consequences:** No rework; docs reference owner phase numbers. The A4 SOC triage loop
  and SVC-LLM gateway remain a planned future phase.

### ADR-0020 — Isolated Windows VM for L1 is OPTIONAL and DEFERRED (synthetic AD only)
- **Date:** 2026-12-25 · **Status:** Accepted (Phase 05)
- **Context:** The Phase-05 (L1) directive gates an isolated Windows VM on a review of RAM,
  storage, licensing **and** explicit owner approval. The host is modest (15 GiB RAM,
  KI-001), KVM/libvirt is not provisioned (KI-003), and a Windows Server VM needs a
  license plus several GiB of RAM and tens of GiB of disk.
- **Decision:** L1 (SVC-IDENTITY) runs on a **declared synthetic AD inventory + prerecorded
  Windows/Sysmon events** — no Windows VM is stood up. A live isolated Windows/AD VM remains
  an **optional, opt-in** component, to be stood up only after a resource/licensing review
  and explicit owner approval (mirrors ADR-0017 for ModSecurity/CRS).
- **Consequences:** No heavy VM on the budget; the lab is fully reproducible from committed
  fixtures. Detections are validated on labelled synthetic events (KI-019); real-directory
  validation would require the opt-in VM.

### ADR-0021 — Identity lab integrates with the central SIEM via shared asset identifiers
- **Date:** 2026-12-25 · **Status:** Accepted (Phase 05) · **Extends:** ADR-0018
- **Context:** The directive requires integrating identity events with the central SIEM and
  shared asset identifiers, while the lab needs its own domain objects (scan runs, AD
  inventory snapshot, findings, remediation).
- **Decision:** Identity events are forwarded into SVC-SIEM through the existing
  **Windows (structured)** and **Sysmon (structured)** parsers (`app/identity/siem_bridge.py`),
  using host/user as **shared asset identifiers** so identity activity correlates with web
  and other lab telemetry. The lab's own results persist in dedicated tables
  (`identity_scan_runs`, `ad_users`, `ad_groups`, `identity_findings`,
  `identity_remediation_items`). Identity risk and domain posture are documented heuristics.
- **Consequences:** One event store; identity events reuse the existing `win_*`/`sysmon_*`
  detection rules and correlation; the lab keeps a focused identity domain model.

### ADR-0022 — Phishing dataset: synthetic-primary with an opt-in local external adapter (L4)
- **Date:** 2026-12-29 · **Status:** Accepted (Phase 06)
- **Context:** The directive asks for "synthetic emails and appropriately licensed defensive
  research datasets." Auto-downloading external corpora conflicts with the offline,
  reproducible, no-PII posture of prior phases and raises licensing questions.
- **Decision:** The default corpus is **fully synthetic and committed** (deterministic
  generator, `synthetic_data/phishing/{baseline,tuned}`). An **opt-in local adapter**
  (`PHISHING_EXTERNAL_DATASET_DIR`) lets an operator drop in an appropriately-licensed
  research corpus (e.g. SpamAssassin, Nazario) by hand; such corpora are **never
  auto-downloaded and never committed**, and licensing review is the operator's
  responsibility (mirrors the ModSecurity/CRS and Windows-VM deferrals, ADR-0017/0020).
- **Consequences:** Reproducible, offline, license-clean by default; a clear seam for more
  realistic evaluation when an operator supplies a corpus. Measured metrics reflect
  synthetic difficulty (KI-021).

### ADR-0023 — ML stack is scikit-learn, CPU-only (L4)
- **Date:** 2026-12-29 · **Status:** Accepted (Phase 06) · **Implements:** CLAUDE.md §4
- **Context:** L4 needs NLP + classification. The workstation has no usable GPU and a tight
  RAM budget; heavy transformer/spaCy pipelines are out of scope.
- **Decision:** Use **scikit-learn** (TF-IDF + Logistic Regression / Random Forest),
  `numpy`/`scipy`/`joblib`, all **CPU-only** and pinned. NLP stays classical (n-gram TF-IDF
  + lightweight linguistic features). No transformers, no local LLM.
- **Consequences:** First phase to add ML dependencies (~sub-second training at lab scale;
  process peak RSS rises to ~280 MiB with the ML stack loaded — still far within budget).

### ADR-0024 — Phishing classification integrates with the SIEM via the existing email source (L4)
- **Date:** 2026-12-29 · **Status:** Accepted (Phase 06) · **Extends:** ADR-0018
- **Context:** Classification events must reach the central SIEM without a parallel store or
  new detection content.
- **Decision:** Predicted-phishing (and DMARC-failing) messages are forwarded through the
  SIEM's existing **`email`** source parser (`app/phishing/siem_bridge.py`), reusing the
  shipped Sigma rules `email_phishing_detected` (action=`email_phishing`, T1566.002) and
  `email_dmarc_failure` (dmarc=`fail`, T1566.001). Recipient and sender domain are the
  shared identifiers. Lab results persist in dedicated `phish_*` tables.
- **Consequences:** One event store; no new rules; phishing correlates with other telemetry.

### ADR-0025 — Logistic Regression is the explainable classifier of record; leakage controlled by template-group split (L4)
- **Date:** 2026-12-29 · **Status:** Accepted (Phase 06)
- **Context:** The directive requires explainable risk scoring, comparison of LR and RF
  baselines, and prevention of train-test leakage.
- **Decision:** **Logistic Regression** is the classifier of record — every score is
  explained by signed coefficient × feature contributions (tokens + structured features).
  **Random Forest** is trained alongside purely for baseline comparison (leaderboard).
  Leakage controls: exact-duplicate removal, **train/test split by template group** (no
  scenario straddles the split), TF-IDF vocabulary and scaler fit on **train only**, and
  the decision threshold tuned on a **validation slice carved from train** (never the test
  split). All metrics are **measured** on the held-out split and reported as-is — no target
  accuracy is assumed.
- **Consequences:** Honest, explainable scoring; comparison satisfied; strict holdout makes
  hard "stealth" cases (text-only BEC) genuinely harder, which the before/after shows.

### ADR-0026 — Static malware analysis uses yara-python + pefile + asn1crypto (CPU-only, no execution) (L5)
- **Date:** 2026-12-29 · **Status:** Accepted (Phase 07)
- **Context:** The directive requires file identification, PE metadata, digital-signature
  inspection and YARA matching for **static** analysis, on the modest workstation.
- **Decision:** Add three pinned, CPU-only dependencies: **`yara-python`** (real `.yar`
  rule syntax; native libyara bundled in the wheel), **`pefile`** (pure-Python PE parsing)
  and **`asn1crypto`** (pure-Python certificate-chain parsing). File-type identification uses
  an **in-house magic-byte sniffer** — no `libmagic` system dependency. All parsing runs over
  an in-memory byte buffer; **no artifact is ever executed**.
- **Consequences:** Authentic YARA + PE tooling at low cost (scan ≈0.3 s, peak RSS ≈88 MiB);
  one native dependency (libyara) accepted for authenticity; the sniffer covers a fixed,
  documented type set (see KI-031).

### ADR-0027 — File-analysis events use a new SIEM `file` source; behaviour reuses `sysmon` (L5)
- **Date:** 2026-12-29 · **Status:** Accepted (Phase 07)
- **Context:** The directive requires integrating file-analysis events with the central SIEM.
  Static verdicts do not map onto any existing source; prerecorded behaviour does.
- **Decision:** Add a single new `SourceType.file` + `parse_file` parser and **two** Sigma
  rules (`malware_yara_match`, `malware_high_entropy_pe`) — the only new detection content.
  Prerecorded process/registry/network evidence is forwarded as **`sysmon`** events, reusing
  the shipped Sysmon rules (temp execution, encoded PowerShell, …) so malware activity
  correlates with the rest of the platform.
- **Consequences:** Minimal new detection surface; cross-lab correlation demonstrated
  (a full scan forwards verdicts + behaviour → alerts). SIEM enabled-rule count 25 → 27.

### ADR-0028 — Static-only boundary; EICAR assembled at runtime; dynamic sandbox deferred (L5)
- **Date:** 2026-12-29 · **Status:** Accepted (Phase 07)
- **Context:** The directive mandates distinguishing static analysis from dynamic execution,
  using approved test files, and evaluating VM-based sandboxing separately.
- **Decision:** The lab is **static only** — nothing is executed, ever. The approved **EICAR**
  AV test string is **assembled from fragments at runtime** so the full detectable sequence
  never appears contiguously in a committed file (avoids repo-level AV quarantine); its YARA
  rule matches only benign descriptive fragments. Artifact **bytes are never committed**;
  they are regenerated deterministically, and uploads are stored non-executable under the
  git-ignored `reports/malware_samples/`. Dynamic VM detonation (FR-030/FR-047) is written up
  as a **separate, future P2** capability and is not built in this phase.
- **Consequences:** Clear, safe boundary; the dashboard and docs state static-only explicitly;
  dynamic sandboxing is scoped out with its own future evaluation.

### ADR-0029 — PE signature: metadata (pefile) + full chain parse (asn1crypto), not crypto-verified (L5)
- **Date:** 2026-12-29 · **Status:** Accepted (Phase 07)
- **Context:** The owner chose both signature metadata inspection and full certificate-chain
  parsing. Authenticode cryptographic verification of a hand-built synthetic PE is infeasible.
- **Decision:** Report Authenticode **metadata** (signature present/absent, directory size,
  embedded cert count) via `pefile`, and parse the **full certificate chain** (signer CN,
  issuer CN, validity) via `asn1crypto`. Cryptographic Authenticode verification (PE hash
  match) is **intentionally not asserted** on synthetic samples — `verified` reflects only
  presence + parseability of the chain (see KI-027). All chain parsing is wrapped so hostile
  bytes can never crash analysis. Lab posture reflects **analysis coverage/integrity**, not
  how many artifacts were flagged, so detecting malware never lowers posture.
- **Consequences:** Rich, honest signature reporting with one pure-Python dependency; no false
  claim of cryptographic trust; posture is a documented heuristic (see KI-029).

### ADR-0030 — Digital twin is a deterministic, fully-synthetic enterprise on cybersentinel.test (SVC-TWIN)
- **Date:** 2026-12-29 · **Status:** Accepted (Phase 08)
- **Context:** The directive requires a fictional organisation (100 employees, assets,
  policies, etc.) with consistent identifiers across assets, identities, labs and
  timestamps, and reproducible datasets — and that no real company data is ever used.
- **Decision:** Build **CyberSentinel Enterprise** on the RFC-6761 reserved domain
  **`cybersentinel.test`** (RFC-5737 IPs). A seeded, deterministic generator
  (`twin/catalog.py`) produces 100 employees across 8 departments, a workstation each,
  12 business servers, fictional admin accounts, synthetic web apps, a local email-infra
  representation, synthetic cloud resources, business-critical asset classifications
  (crown_jewel/high/medium/low) and 8 security policies. Canonical IDs: `CSE-EMP-NNNN`,
  `CSE-AST-…`, `WS-NNNN`, `SRV-NN`, UPN `first.last@cybersentinel.test`. Persisted to
  `twin_*` tables via an idempotent seed; every entity/event is tagged `synthetic: true`.
- **Consequences:** The twin is the platform's canonical cast; reproducible for a given
  seed; no real data anywhere (KI-032).

### ADR-0031 — Scenario replay correlates all five labs into one incident by shared entity; precise reset (SVC-TWIN)
- **Date:** 2026-12-29 · **Status:** Accepted (Phase 08)
- **Context:** The directive requires demonstrating correlation of related email, identity,
  web, file-analysis and SIEM events into a **unified incident**, plus deterministic replay
  and reset.
- **Decision:** Prerecorded scenarios (`twin/scenarios.py`) emit ordered, cross-source
  events that **share the attacker `source_ip`** (and target employee), so the existing SIEM
  correlation engine (key priority ip > user > host) groups the resulting alerts into a
  **single incident** spanning email + identity (windows/sysmon) + web (nginx) + file + cloud.
  A one-line enabler lets the SIEM `file` parser carry `src_ip` so L5 verdicts join that
  incident. Replay (`twin/replay.py`) runs through the normal ingest → detect → correlate
  pipeline and records the exact event/alert/incident ids it produced, so **reset** removes
  precisely that data. No correlation logic was changed.
- **Consequences:** The flagship "Finance BEC" scenario yields one incident drawing alerts
  from 6 telemetry sources; reset is exact and idempotent. Unification depends on the shared
  entity by design (KI-033).

### ADR-0032 — The five lab generators are twin-aware via a shared Cast (backward-compatible)
- **Date:** 2026-12-29 · **Status:** Accepted (Phase 08)
- **Context:** The twin should connect all five labs through a shared cast, without
  destabilising the existing lab tests/dashboards.
- **Decision:** Expose a canonical `Cast` (`twin/integrate.py: twin_cast()`); lab synthetic
  generators accept an **optional** `cast` so their telemetry binds to canonical twin
  identities. Implemented on the two central generators — **SIEM** (`generate(cast=…)` rebinds
  hosts/users/IPs/email domain) and **phishing** (`generate_corpus(cast=…)` rebinds recipients)
  — with defaults unchanged (no regression). The remaining labs (identity, web, malware) are
  connected through the **scenario layer**, whose cross-lab events already reference twin
  entities (demonstrated end-to-end by the unified incident).
- **Consequences:** Genuine cast + generator retrofit with zero change to the 103 prior tests;
  extending the `cast` hook to the other standalone generators is trivial future work (KI-034).

### ADR-0033 — SVC-LLM: deterministic decision + LLM rationale, offline by default (A4)
- **Date:** 2026-12-30 · **Status:** Accepted (Phase 09)
- **Context:** FR-022 requires each agent to pair a deterministic analyzer with an LLM
  reasoning layer; FR-025 requires A4 to triage alerts (enrich, de-duplicate, suggest
  severity + next action). The workstation is modest and LLM calls cost money/egress.
- **Decision:** The **deterministic core owns the decision** (verdict, confidence,
  suggested severity, recommended action, de-duplication) using stored-event enrichment
  only; **SVC-LLM only writes the human-readable rationale**. The gateway (`app/llm/`)
  reaches the **Anthropic API only when `llm_enabled` is true AND `ANTHROPIC_API_KEY` is
  set**; otherwise it returns a deterministic, clearly-labelled **offline** rationale with
  no egress and no cost. Default model when enabled is **`claude-sonnet-5-6`** (env-override).
  The SDK is imported lazily so the offline path never loads it.
- **Consequences:** Tests/CI and the default workstation run fully offline and
  deterministic; real LLM rationales are an opt-in per environment. A4 triage is always
  available regardless of LLM state. Rationale quality offline is templated (KI-036).

### ADR-0034 — SVC-LLM is the sole egress point, with redaction, a cost guard and metadata-only logging (FR-029)
- **Date:** 2026-12-30 · **Status:** Accepted (Phase 09)
- **Context:** FR-029 requires that LLM calls go only through SVC-LLM with a server-side
  key and **no secrets/PII in prompts**.
- **Decision:** All LLM access funnels through the gateway. Before any prompt leaves it,
  `redaction.redact()` masks email local-parts (domain kept for context), API-key/token-like
  strings, `secret|password|token|…=value` pairs and 7+ digit runs; host names and
  (synthetic, RFC-5737) IPs are preserved as analytic context. A cost guard truncates the
  prompt to `llm_max_prompt_chars` and caps output tokens; only **metadata** (backend, model,
  redaction count, est. tokens, latency) is logged — never raw prompt/response content. The
  API key is env-only (no default) and never committed. An LLM failure degrades to the
  offline rationale (triage never breaks).
- **Consequences:** No secrets/PII can reach the API by construction; cost is bounded;
  redaction is best-effort pattern-based (KI-038).

### ADR-0035 — Agents wrap their lab's analysis under the AgentFinding contract (A2–A6)
- **Date:** 2026-12-30 · **Status:** Accepted (Phase 09B)
- **Context:** FR-021/022 require each specialist agent to pair a deterministic analyzer
  with the LLM reasoning layer and expose an `analyze(context) → finding` contract; the
  six-agent MVP target must be met without placeholders.
- **Decision:** A shared `BaseAgent` runs each lab's **existing, approved analysis service**
  (A2→identity, A3→websec, A5→phishing, A6→malware; A4 keeps the preserved SOC triage core)
  and emits evidence-backed `AgentFinding`s (verdict via a consistent severity→risk map,
  confidence, features, evidence validation, SVC-LLM/offline rationale, model_meta). Findings
  persist to `agent_findings` and are audited. Each run is bounded by a per-agent findings cap
  and a cooperative time budget (resource limits); failures are isolated. Agents call only
  their lab's analytical interfaces — no offensive actions.
- **Consequences:** All six agents are real and functional over synthetic lab data (not
  wrappers of hardcoded responses); verdicts are transparent heuristics (KI-039); timeouts are
  cooperative, not preemptive (KI-040).

### ADR-0036 — A1 Commander orchestrates and correlates across labs (FR-020)
- **Date:** 2026-12-30 · **Status:** Accepted (Phase 09B)
- **Context:** A1 must route to specialists, aggregate findings, de-conflict and correlate
  cross-lab, without performing domain analysis itself.
- **Decision:** `commander.orchestrate()` dispatches the selected specialists (default A2–A6),
  isolates each dispatch (one failure/timeout never aborts the sweep), aggregates findings,
  **correlates** those sharing an entity (target/domain/host/ip/hash) or ATT&CK technique across
  ≥2 agents, ranks by verdict×confidence×severity, composes a deterministic summary (SVC-LLM
  narrative only when the gateway is active), and persists an `agent_runs` record. Offline is
  the default — the mock (offline) provider backs all tests, no egress.
- **Consequences:** End-to-end multi-agent sweep with real cross-lab correlation (e.g. a
  shared ATT&CK technique linking identity + SOC findings); reproducible and offline-safe.

### ADR-0037 — Reporting is computed from live DB records; generated reports are persisted + exported (Phase 10)
- **Date:** 2026-12-30 · **Status:** Accepted (Phase 10)
- **Context:** The directive requires professional report generation (posture scorecard,
  per-lab/agent/incident reports, ATT&CK coverage, exec summary, remediation, MD/JSON export,
  PDF-ready, timestamps/ids/audit, RBAC) without fabricating metrics.
- **Decision:** `app/reporting/` computes every figure from actual database records and cheap
  measurements (event-capacity via a dry generator run; live process RSS). Read endpoints
  (`/reports/*`, viewer) render reports live; `POST /reports/generate` (analyst) persists a
  timestamped, uniquely-identified `report_runs` row and exports Markdown + JSON to the
  git-ignored `reports/generated/` dir; export is audited. Reports separate synthetic data,
  confirmed findings and unresolved issues, and use a Critical/High/Medium/Low/Informational
  classification. The Reports dashboard renders all sections with a print/PDF stylesheet.
- **Consequences:** Reproducible, honest reporting; posture reflects whatever the latest lab
  scan was (KI-042); exports are best-effort to a git-ignored dir (KI-044).

### ADR-0038 — Release gate blocks only on unresolved critical SECURITY issues (Phase 10)
- **Date:** 2026-12-30 · **Status:** Accepted (Phase 10)
- **Context:** "Block release when known critical security issues remain unresolved." A
  completeness gap or an expected synthetic detection is not a security defect.
- **Decision:** `validation.release_gate` blocks only when a security-category control **fails**
  or an unresolved critical security defect exists. Partial controls (e.g. no automated a11y
  suite) are surfaced as **caveats**, not blockers. Open critical *alerts* are synthetic lab
  detections and are reported as caveats, never as release blockers. The 20-item control matrix
  reports pass/partial/not_tested/fail with concrete evidence (a measurement or a named test);
  "pass" is never asserted without backing. Failures are never suppressed.
- **Consequences:** Current status: release **cleared** (19/20 controls pass, 1 partial a11y
  caveat; no critical security issue). Honest, auditable gate.

### ADR-0039 — v1.0.0-mvp release packaging; tag proposed, not pushed (Phase 11)
- **Date:** 2026-12-31 · **Status:** Accepted (Phase 11)
- **Context:** The project must be packaged for academic evaluation and future enterprise demos
  without claiming production readiness or publishing a release prematurely.
- **Decision:** Finalize the release documentation set — `docs/PROJECT_REPORT.md` (abstract,
  problem, objectives, literature review with **verified** references, feasibility, methodology,
  evaluation, limitations, future, commercial), `INSTALLATION`, `USER_MANUAL`, `DEVELOPER_GUIDE`,
  `DIAGRAMS` (use-case/DFD/ERD/sequence), `DEMO_SCRIPT` (reproducible technical + company demos),
  `VIVA_QA`, `PRESENTATION_OUTLINE`, root `CHANGELOG.md` + `RELEASE_NOTES.md`, and a README docs
  index. Propose the annotated tag **`v1.0.0-mvp`** on the Phase 11 commit but **do not create,
  push or publish** it without owner approval. The repository was reviewed for secrets/
  confidential data/unnecessary generated files (none found; CI uses labelled non-production
  values). Literature references are limited to canonical, independently verifiable standards/
  tools/papers — **no fabricated citations**. Release notes state plainly that the platform is a
  research/education MVP and **not production-ready without independent validation**.
- **Consequences:** The project is evaluation-ready and demo-ready; the release tag awaits the
  owner's explicit go-ahead.

### ADR-0040 — Live-data integration: host-side read-only collectors + data provenance + monitoring modes
- **Date:** 2026-12-31 · **Status:** Accepted (live-data integration, Phase B/C increment)
- **Context:** The platform must analyse genuine local telemetry (not only synthetic data) while
  never representing synthetic data as real, on the modest workstation, without exposing the
  Docker socket to the app (SECURITY_POLICY).
- **Decision:** A **host-side, read-only collector** (`collectors/live_collector.py`, stdlib +
  psutil, no new deps) collects auth.log, host metrics, listening sockets and processes and
  pushes batches to an authenticated **`POST /api/v1/live/ingest`** endpoint. Events gain
  **provenance**: `data_classification` ('live' | 'synthetic') + `collector` columns (migration
  0011); live data flows through the existing ingest → detect → correlate pipeline. A global
  **monitoring mode** (live/demo/hybrid) in `platform_config` governs how dashboards filter by
  provenance; unavailable sources show **NOT CONNECTED**, never fabricated. New SourceTypes
  (`host_metrics`/`host_net`/`host_process`) + parsers; `linux_auth` extended for Ubuntu 24.04
  ISO-8601 timestamps. The CPU metric bug (`cpu_percent(interval=None)` → spurious 100%) is fixed
  with a short sampled interval. Collectors authenticate as admin; ingestion is admin-gated,
  bounded and audited.
- **Consequences:** Genuine host telemetry validated end-to-end (real auth.log + metrics + ports
  stored as LIVE, detection fires); live/synthetic always separable; never conflated. This is the
  first increment (Phases B+C); dashboards beyond Event Explorer, the five labs' live sources, and
  evidence-over-live agents (Phases D–F) remain to be built (see KNOWN_ISSUES).
