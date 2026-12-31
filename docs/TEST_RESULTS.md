# TEST_RESULTS.md

Running record of test executions against the RTM. Updated at the end of each phase.
Status legend: ✅ pass · ❌ fail · ⬜ not yet run · ⏸ blocked.

## Phase 05 — Active Directory Security & Defense (L1 / A2) (2026-12-25)

Backend: **64 tests passed** (14 new identity tests), **90% coverage**, ruff + mypy clean
(89 source files), migrations 0001→0004 up/down ok. Frontend: typecheck clean, build ok
(229 KB / 70.7 KB gz), **13 unit + e2e green** incl. the new L1 dashboard. Defensive,
synthetic-data-only: a declared synthetic domain (`CORP.LOCAL`) + prerecorded Windows/Sysmon
events. Reproducible fixtures under `synthetic_data/identity/{baseline,hardened}`. No
Windows VM is run (ADR-0020); no credential theft / privilege escalation / lateral movement.

| TC | Requirement | Status | Evidence |
|----|-------------|--------|----------|
| TC-026 | FR-026 A2 AD/identity analysis on synthetic logs | ✅ | privileged-account hygiene, password-policy + GPO review, Kerberos/NTLM + lockout + unusual-login + privilege-change + audit-clear detection, identity risk scoring — unit + API tested |
| TC-043 | FR-043 L1 emits identity telemetry into SVC-SIEM | ✅ | `siem_bridge` forwards Windows+Sysmon; scan ingests 264 events/run raising 15 alerts via existing `win_*` rules; integration test asserts events created |

### Measured performance (Core profile, scale 1.0)

| Metric | Result |
|--------|--------|
| Full scan (analyze + persist + SIEM forward) | **~0.32 s** baseline · ~0.12 s hardened |
| Analyzers only | **~1.4 ms** |
| SIEM events forwarded per scan | **264** (Windows + Sysmon), 0 parse errors; 15 alerts raised |
| Posture (baseline → hardened) | **3 (F) → 100 (A)** |
| Privileged accounts (baseline → hardened) | **16 → 3** |
| Before/after remediation | **33 findings resolved**, 0 introduced (regression passed), score Δ **+97** |
| Peak process RSS | ~**78 MiB** |

Identity risk and domain posture are documented heuristics over the synthetic domain
(KI-019); L1 runs on synthetic + prerecorded data only (KI-020).

---

## Phase 04 — Web Application Security & WAF Defense (L2 / A3) (2026-12-25)

Backend: **50 tests passed** (19 new web-security tests), **89% coverage**, ruff + mypy
clean (74 source files), migrations 0001→0003 up/down ok. Frontend: typecheck clean,
build ok (222 KB / 69.8 KB gz), **13 unit + e2e green** incl. the new L2 dashboard.
Defensive, synthetic-data-only: a declared app profile + synthetic HTTP transactions.
Reproducible fixtures committed under `synthetic_data/websec/{baseline,remediated}`.
No external targets; no exploitation; ModSecurity/CRS not run live (ADR-0017).

| TC | Requirement | Status | Evidence |
|----|-------------|--------|----------|
| TC-027 | FR-027 A3 web/WAF analysis on synthetic logs | ✅ | header/TLS/session/authz review, request-anomaly detection, WAF classification + FP analysis, masking validation, exposure detection, posture scoring — all unit + API tested |
| TC-044 | FR-044 L2 emits web/WAF telemetry into SVC-SIEM | ✅ | `siem_bridge` forwards nginx+WAF sources; scan ingests 1,418 events/run; integration test asserts events created |

### Measured performance (Core profile, scale 1.0 — 709 transactions/run)

| Metric | Result |
|--------|--------|
| Full scan (analyze + persist + SIEM forward) | **~1.6 s** baseline · ~1.1 s remediated |
| Analyzers only (709 transactions) | **~5.5 ms** |
| SIEM events forwarded per scan | **1,418** (nginx + WAF), 0 parse errors |
| Posture (baseline → remediated) | **20 (F) → 84 (B)** |
| PII masking pass-rate (baseline → remediated) | **0% → 100%** |
| Before/after remediation | **28 findings resolved**, 0 introduced (regression check passed), score Δ **+64** |
| Peak process RSS | ~**91 MiB** |

### WAF effectiveness (labelled synthetic traffic — not a real-CRS efficacy claim, KI-018)

| Metric | Baseline (untuned WAF) |
|--------|------------------------|
| Recall (attacks blocked) | **0.70** |
| Precision (blocks that were attacks) | **0.724** |
| False-positive rate (benign blocked) | **0.012** |

The remediated profile tunes the WAF to block every synthetic attack and removes the
benign false positive. Posture, header/TLS grades, masking and WAF effectiveness are
documented heuristics over the synthetic target (KI-016/017/018).

---

## Phase 03 — SIEM & SOC Intelligence (2026-12-25)

Backend: **30 tests passed** (11 new SIEM tests), **85% coverage**, ruff + mypy clean,
migrations up/down ok. Frontend: typecheck clean, build ok, 13 unit + 16 e2e green with
the new SOC screens. Full stack validated in Docker (rules synced on startup, pipeline
driven via the API). **25 detection rules**, **11,325 synthetic events** (> 10k target).

| TC | Requirement | Status | Evidence |
|----|-------------|--------|----------|
| TC-010 | FR-010 ingest/normalize/dedup | ✅ | `test_siem` ingest idempotency; 11,325 parsed, 0 errors, DB-level dedup |
| TC-011 | FR-011 indexed search | ✅ | filter + full-text tests; live search 7–24 ms over 11k events |
| TC-012 | FR-012 detection rules → alerts | ✅ | 25 Sigma-subset rules; 1,215 alerts raised; per-rule unit + API tests |
| TC-013 | FR-013 correlation → incidents | ✅ | correlation produced 112 incidents; incident detail + timeline + notes tested |
| TC-040 | FR-040 L3 SOC loop | ◑ | ingest→detect→correlate→triage loop live end-to-end; A4 agent triage is Phase 04 |

### Measured performance (Core profile)

| Metric | Result |
|--------|--------|
| Synthetic events generated/ingested | **11,325** (0 duplicates, 0 parse errors) |
| Pipeline throughput (ingest + detect + correlate) | ~**975 events/sec** (~11.6 s total) |
| Event search latency (10k+ events) | **7–24 ms** (target < 5 s) — well under |
| Detection rules | **25** enabled, all firing on injected attacks |
| Alerts / incidents | 1,215 alerts · 112 incidents |
| Measurement-process RSS | ~108 MiB |

### Detection accuracy (labelled synthetic set — not a real-world efficacy claim, KI-015)

| Metric | Result |
|--------|--------|
| Recall (malicious events alerted) | **1.000** (1,125 malicious events) |
| Precision (alerted events that are malicious) | **1.000** |
| False-positive rate (benign events alerted) | **0.000** (10,200 benign events) |
| Rules firing on their injected attacks | **25 / 25** |

Sigma compatibility: a documented **subset** only — no full-compatibility claim (KI-013).

---

## Phase 02 — Enterprise Web Platform (2026-12-25)

Frontend (SVC-WEB). TypeScript typecheck clean; production build succeeds
(198 KB JS / 64 KB gzip, 71 modules). **Unit: 13 passed** (Vitest + RTL).
**E2E: 16 passed** (Playwright, chromium + Pixel-5 mobile) covering authentication,
navigation and access control. Responsiveness and accessibility verified.

| TC | Requirement | Status | Evidence |
|----|-------------|--------|----------|
| TC-050 | FR-050 dashboard | ✅ (foundation) | App shell + Executive Overview/SOC render live platform health; alert/incident panels are honest "no data yet" pending SIEM |
| TC-051 | FR-051 search UI | ◑ partial | Searchable/sortable `DataTable` tested + used by Users/Audit; SIEM-backed event search awaits Phase 03 |
| TC-052 | FR-052 agent console | ⬜ | AI Commander is an honest "Planned" placeholder (agents arrive Phase 04+) |

Also exercised now (real backends): auth/login+me (TC-002), RBAC gating (TC-003),
audit log view (TC-007), platform/resource monitoring (NFR-007).

Frontend test inventory:
- Unit: `roles` (RBAC math), `DataTable` (search/empty), `ThemeToggle` (theme persist),
  `ProtectedRoute` (anonymous→login, loading, role gating).
- E2E: `auth.spec` (redirect, login, logout), `navigation.spec` (section nav, 404),
  `access-control.spec` (viewer hidden admin nav, viewer→/forbidden, admin reaches
  user mgmt + audit).

Accessibility measures: skip-link, semantic landmarks (`nav`/`main`/`header`),
`aria-sort` on sortable columns, `role="progressbar"` meters, `role="alert"` errors,
`aria-pressed` toggles, visible focus outlines, color never the sole signal (severity
chips carry text + dot). Responsiveness: off-canvas drawer < 960px, stacked labelled
table rows < 640px; verified by the mobile Playwright project and screenshots.

---

## Phase 01 — Core Infrastructure (2026-12-24)

Backend test suite: **19 passed**, 0 failed, **89% line coverage** (pytest + coverage)
against PostgreSQL 16. Lint (ruff) and type-check (mypy, 32 files) both clean. Alembic
`0001_initial_core_schema` validated upgrade → downgrade → re-upgrade. Full Docker
Compose stack built and brought up; live end-to-end checks performed against the
containerized API. Resource consumption measured.

| TC | Requirement | Status | Evidence |
|----|-------------|--------|----------|
| TC-002 | FR-002 auth | ✅ | `test_auth.py` (login/refresh/me) + live login as bootstrap admin; bad creds→401 |
| TC-003 | FR-003 RBAC | ✅ | `test_rbac.py` + live: viewer→403 on user create, analyst→403 on audit |
| TC-006 | FR-006 health | ✅ | `test_health.py` + live `/healthz` ok, `/readyz` ready, `/api/v1/openapi.json` 200 |
| TC-007 | FR-007 audit | ✅ | `test_users.py::test_actions_are_audited` (login + user.create recorded) |
| TC-092 | NFR-003 secrets | ✅ (config) | gitleaks job in CI; `.env` git-ignored; no secrets in tracked files |

Partial/foundational (full criteria belong to later phases):
- **TC-001** (FR-001 API+OpenAPI): OpenAPI served & validated in tests; endpoint set
  completes as features land → keep ⬜ until P02 close.
- **TC-090** (NFR-001 budget): measured — see below. Formal gate re-run with SIEM in P03.

### Resource measurement (Core profile, Phase 01 stack, idle)

| Container | CPU | Memory |
|-----------|-----|--------|
| api (FastAPI) | ~0.1% | **70.7 MiB** |
| db (PostgreSQL 16) | ~2.3% | **29.3 MiB** |
| web (nginx static) | ~0.0% | **4.4 MiB** |
| **Stack total** | — | **≈ 105 MiB** |

Image sizes: api 331 MB, web 73.8 MB, postgres 435 MB. Well within the 12 GiB Core
budget (NFR-001) — leaves ample headroom for SIEM/agents in later phases.

---

## Phase 00 — Architecture & Requirements

No executable tests existed in the documentation-only phase. Remaining undefined-phase
test cases below are seeded so later phases only flip statuses.

| TC | Requirement | Phase introduced | Status | Notes |
|----|-------------|------------------|--------|-------|
| TC-001 | FR-001 | P02 | ⬜ | |
| TC-002 | FR-002 | P01 | ✅ | auth implemented & validated |
| TC-003 | FR-003 | P01 | ✅ | RBAC implemented & validated |
| TC-004 | FR-004 | P02 | ⬜ | persistence proven (users/audit); formal TC in P02 |
| TC-005 | FR-005 | P02 | ⬜ | queue arrives in P02 |
| TC-006 | FR-006 | P01 | ✅ | health/readiness validated |
| TC-007 | FR-007 | P01 | ✅ | audit logging validated |
| TC-010 | FR-010 | P03 | ✅ | ingest/normalize/dedup validated |
| TC-011 | FR-011 | P03 | ✅ | indexed search 7–24 ms over 11k events |
| TC-012 | FR-012 | P03 | ✅ | 25 rules → 1,215 alerts |
| TC-013 | FR-013 | P03 | ✅ | correlation → 112 incidents + timelines |
| TC-014 | FR-014 | P07 | ⬜ | |
| TC-020 | FR-020 | P09B | ✅ | A1 Commander orchestrates A2–A6, aggregates + correlates cross-lab findings into one sweep (13 tests) |
| TC-021 | FR-021 | P09B | ✅ | All six agents expose analyze(context)→AgentFinding with validated evidence + confidence (A2/A3/A4/A5/A6 + A1) |
| TC-022 | FR-022 | P09 | ✅ | A4 pairs a deterministic analyzer with the SVC-LLM reasoning layer (offline/Anthropic); other agents follow in later phases |
| TC-023 | FR-023 | P06 | ✅ | A5/L4 phishing classifier: phish/benign + explainable score (LR of record, RF compared); measured on held-out split |
| TC-024 | FR-024 | P07 | ✅ | A6/L5 static analysis: hashes, type, entropy, PE + signature metadata, strings/IOCs, YARA, explainable verdict (20 tests) |
| TC-025 | FR-025 | P09 | ✅ | A4 triages a SIEM alert: enrich + de-duplicate + suggest severity/verdict/next action; alert→triaged + case note (7 tests) |
| TC-026 | FR-026 | P05 | ✅ | L1 AD/identity analysis (14 tests); posture F→A, 33 findings resolved |
| TC-027 | FR-027 | P04 | ✅ | L2 web/WAF analysis (19 tests); posture F→B, masking 0→100% |
| TC-028 | FR-028 | P09B | ✅ | Every agent finding is persisted (agent_findings) and audited; A1 sweeps recorded in agent_runs |
| TC-029 | FR-029 | P09 | ✅ | LLM access only via SVC-LLM; prompts redacted (no secrets/PII), metadata-only logging, server-side key |
| TC-040 | FR-040 | P03/P04+ | ◑ | SIEM loop live; agent triage in the SOC-agent phase |
| TC-043 | FR-043 | P05 | ✅ | L1 forwards identity (Windows/Sysmon) telemetry into SVC-SIEM (264 events/scan, 15 alerts) |
| TC-044 | FR-044 | P04 | ✅ | L2 forwards web/WAF telemetry into SVC-SIEM (1,418 events/scan) |
| TC-041 | FR-041 | P06 | ✅ | L4 generates labelled synthetic phishing+benign corpora (baseline 240 / tuned 280 msgs) feeding A5 |
| TC-042 | FR-042 | P07 | ✅ | L5 accepts artifacts (synthetic corpus + non-executable upload) into an isolated workspace feeding A6 static analysis |
| TC-045 | FR-045 | P08 | ✅ | SVC-TWIN models a 100-employee enterprise and drives deterministic cross-lab scenario replay into one unified incident (10 tests) |
| TC-050 | FR-050 | P02 | ✅ | dashboard foundation (live platform health) |
| TC-051 | FR-051 | P02/P03 | ◑ | search UI built & tested; SIEM backing in P03 |
| TC-052 | FR-052 | P09B/P10 | ✅ | AI Commander console live (roster + cross-lab sweep + correlations + top findings) |
| TC-090 | NFR-001 | P10 | ✅ | measured peak RSS ~210 MiB over a full exercise (11,325 events + agents + reports); within ~12 GiB budget |
| TC-091 | NFR-002 | P10 | ✅ | synthetic data only; SVC-LLM off by default (no egress); L5 no execution; secret-mgmt + egress controls in validation matrix |
| TC-092 | NFR-003 | P01 | ✅ | gitleaks CI job; .env git-ignored |
| TC-093 | NFR-005 | P10 | ✅ | agent sweep sub-second–seconds with per-agent cooperative timeout + findings cap (resource limits) |

**Summary:** Phase 01 TC-002/003/006/007/092; Phase 02 TC-050 (13 unit + 16 e2e);
Phase 03 TC-010/011/012/013 (31 backend tests, 85% cov) + measured perf/accuracy;
Phase 04 TC-027/044 (50 backend tests, 89% cov) + web-security dashboard e2e + measured
scan/WAF results; Phase 05 TC-026/043 (64 backend tests, 90% cov) + identity dashboard e2e +
measured scan results (posture F→A, 33 resolved); Phase 06 TC-023/041 (19 phishing tests;
83 backend total, 90% cov) + phishing dashboard e2e + measured ML results; Phase 07 TC-024/042
(20 malware tests; 103 backend total, 90% cov) + malware dashboard e2e + measured static-analysis
results (posture D→A); Phase 08 TC-045 (10 twin tests; 113 backend total, 90% cov) + twin/asset
dashboards e2e + a measured unified cross-lab incident; Phase 09 TC-022/025/029 (7 SOC tests;
120 backend total, 90% cov) + SOC-agent dashboard e2e + deterministic A4 triage (offline SVC-LLM).
Phase 09B TC-020/021/028 (13 agent tests;
133 backend total, 90% cov) + Commander/agents dashboard e2e + all six agents verified
individually and via an A1 cross-lab sweep; Phase 10 TC-052/090/091/093 (13 reporting +
security-regression tests; 146 backend total, 90% cov) + Reports dashboard e2e + full MVP
scorecard measured + release gate cleared. Next update: end of the next approved phase.

## Phase 06 — AI Phishing Detection (L4 / A5, SVC-PHISH) — 2026-12-29

**Gates:** backend **83 tests pass** (19 new phishing), **90% coverage**, `ruff` + `mypy`
clean (110 source files); migrations `0001→0005` up/down verified; frontend typecheck +
build (238.9 KB / 72.5 KB gz) + **13 unit + e2e** (phishing 6/6; full e2e 33 passed, 1
pre-existing flaky access-control test passed on retry). Live end-to-end smoke test (login →
scan baseline+tuned → compare → models → awareness) passed in-process against Postgres.

**Measured results (scale 1.0, seed 1337; measured on the held-out, leakage-controlled split):**

| Variant | Corpus (phish/legit) | Train/Test | LR F1 | LR recall | LR FPR | ROC-AUC | Posture | SIEM events→alerts |
|---------|----------------------|-----------|-------|-----------|--------|---------|---------|--------------------|
| baseline | 236 (32/204, imbalanced + dups) | 158/78 | 0.889 | 0.80 | 0.00 | 1.00 | 87 (B) | 28 → 50 |
| tuned | 280 (160/120, balanced) | 190/90 | 0.909 | 1.00 | 0.25 | 1.00 | 92 (A) | 168 → 276 |

- **Model comparison (tuned, LR vs RF):** LR F1 0.909 (precision 0.83, recall 1.00) vs RF
  F1 0.769 (precision 0.63, recall 1.00); LR selected as classifier of record (explainable).
- **Before/after (baseline→tuned):** posture Δ **+5** (B→A); **3 findings resolved**
  (`dataset_imbalance`, `duplicate_samples`, `low_recall`), **1 introduced**
  (`high_false_positive_rate` — the honest cost of the recall-maximising threshold).
- **Timings:** training sub-second per model; full scan request ≈1.7 s (baseline) / ≈3.0 s
  (tuned, incl. SIEM forward of 168 email events); inference ≈0.02 ms/msg.
- **Model registry:** 2 versions registered with measured metrics; drift monitoring active.
- **Resources:** process peak RSS ≈**280 MiB** with the scikit-learn/numpy/scipy stack loaded
  (higher than rule-based labs, as expected; far within the 12 GiB budget).
- **Honesty caveats:** KI-021 (synthetic corpus is largely separable → optimistic metrics),
  KI-022 (LR-only explanations), KI-023 (model blobs git-ignored), KI-024 (heuristic posture),
  KI-025 (awareness outcomes simulated; no email sent).

## Phase 07 — Static Malware Analysis (L5 / A6, SVC-MALWARE) — 2026-12-29

**Gates:** backend **103 tests pass** (20 new malware), **90% coverage** (malware package
92%), `ruff` + `mypy` clean (131 source files); migrations `0001→0006` up/down/re-up verified;
frontend typecheck + build (248.1 KB / 74.3 KB gz) + **13 unit + e2e** (malware 6/6; full e2e
suite passed, 1 pre-existing flaky 404 test passed on retry). DB-backed end-to-end run (sync
rules → scan baseline+full → before/after → SIEM forward → upload) validated against Postgres.

**Measured results (scale 1.0, seed 1337; same 11-artifact corpus, analysis profile differs):**

| Profile | Analyzers | Findings | Verdicts (benign/susp/mal) | Posture | SIEM events→alerts |
|---------|-----------|----------|-----------------------------|---------|--------------------|
| baseline | core: hash, type, entropy, strings/IOC, PE | 4 | 6 / 3 / 2 | 61 (D) | 8 → (rules synced) |
| full | + signature, YARA, behaviour | 1 | 5 / 1 / 5 | 95 (A) | 11 → 8 |

- **Before/after (baseline→full):** posture Δ **+34** (D→A); **3 findings resolved**
  (`analyzer_disabled` for signature, YARA, behaviour), **0 introduced**, **1 remaining**
  (`integrity_unverified` — an artifact with no recorded hash; honest).
- **Detection (full):** EICAR → malicious (risk 90), packed PE with dangerous imports →
  malicious (risk 100), download/execute script → malicious, benign text/PDF/signed PE →
  benign; duplicate sample and integrity mismatch both detected.
- **Signature parsing:** signed synthetic PE → signer/issuer CN + validity parsed via
  asn1crypto (metadata only, not crypto-verified — KI-027).
- **SIEM:** full scan forwards artifact verdicts (`file` source) + prerecorded behaviour
  (`sysmon`) → 2 new Sigma rules + existing Sysmon rules fire (enabled rules 25 → 27).
- **Timings/Resources:** baseline scan ≈0.23 s, full scan ≈0.32 s; peak RSS ≈**88 MiB**
  (yara/pefile/asn1crypto; much lighter than the ML lab). Upload limit (8 MiB) enforced.
- **Safety:** static only — nothing executed; artifact bytes never persisted/committed;
  EICAR assembled at runtime; uploads stored non-executable under git-ignored storage.
- **Honesty caveats:** KI-026 (inert/separable synthetic artifacts), KI-027 (signatures
  parsed not verified), KI-028 (bytes not committed), KI-029 (heuristic posture),
  KI-030 (no dynamic sandbox — P2), KI-031 (fixed magic-byte type set).

## Phase 08 — Enterprise Digital Twin (SVC-TWIN) — 2026-12-29

**Gates:** backend **113 tests pass** (10 new twin), **90% coverage**, `ruff` + `mypy`
clean (141 source files); migrations `0001→0007` up/down/re-up verified; frontend typecheck
+ build (257.9 KB / 76.5 KB gz) + **13 unit + e2e** (twin 6/6; full e2e 44 passed, 2
pre-existing flaky tests passed on retry). DB-backed smoke run (seed → replay → unified
incident → reset) validated against Postgres.

**Measured results (seed 20261220):**

- **Catalog:** 100 employees across 8 departments, 122 assets (100 workstations, 12 servers,
  4 web apps, 5 cloud resources, 1 email-infra), 4 fictional admins, 8 policies — all on
  `cybersentinel.test`; deterministic (identical across builds).
- **Unified incident (flagship `CSE-SCN-01`, mode=events):** 7 events injected across
  **6 sources** (email, windows, sysmon, nginx, file, cloud) → 8 alerts → **1 incident**
  (`INC-0000NN`, key `ip:203.0.113.66`, severity high) with per-source alerts
  email 2 / windows 1 / sysmon 1 / nginx 2 / file 1 / cloud 1 — i.e. one incident spanning
  email + identity + web + file analysis + SIEM/cloud, exactly as the directive requires.
- **Reset:** precisely removed the 7 events, 8 alerts, 1 incident and the run record;
  unrelated data untouched.
- **Twin-aware generators:** SIEM `generate(cast=…)` emits telemetry on twin hosts/users;
  phishing `generate_corpus(cast=…)` addresses recipients at `cybersentinel.test`; defaults
  unchanged (no prior test affected).
- **Honesty caveats:** KI-032 (fully synthetic/fictional), KI-033 (unification by shared
  entity, by design), KI-034 (generator retrofit on 2 labs; others via scenario layer),
  KI-035 (reset scoped to scenario-tagged data).

## Phase 09 — A4 SOC Agent + SVC-LLM Triage Loop — 2026-12-30

**Gates:** backend **120 tests pass** (7 new SOC), **90% coverage**, `ruff` + `mypy`
clean (150 source files); migrations `0001→0008` up/down/re-up verified; frontend typecheck
+ build (262.0 KB / 77.4 KB gz) + **13 unit + e2e** (SOC 6/6; full e2e 49 passed, 3
pre-existing flaky tests passed on retry). DB-backed smoke (generate alerts → triage →
batch) validated against Postgres with the gateway **offline**.

**Measured results (gateway offline — the default; deterministic, no egress):**

- **Redaction:** email local-parts, API-key/token strings, `secret=…` pairs and 7+ digit
  runs masked; host names and synthetic IPs preserved (verified on a mixed sample).
- **Gateway status:** `backend=offline`, `active=false`, `redaction=true`, default model
  `claude-sonnet-5-6` — the Anthropic SDK is imported only on the live path.
- **A4 triage (deterministic):** on synthetic SIEM alerts, verdicts split malicious/
  suspicious per the documented heuristic; a fired `nginx_sqli` alert → verdict malicious,
  high severity, confidence ≈0.78, recommended containment action; alert advanced
  `new → triaged`; a second alert on the same rule+entity flagged as a **duplicate**; an
  alert belonging to a correlated incident got an **A4 case note**.
- **Batch triage:** processes open alerts, returns per-verdict counts + gateway backend.
- **Honesty caveats:** KI-036 (rationale templated unless LLM enabled), KI-037 (verdict/
  severity are transparent heuristics), KI-038 (redaction best-effort pattern-based).

## Phase 09B — Agent Implementation & Integration Completion (A1–A6) — 2026-12-30

**Gates:** backend **133 tests pass** (13 new agent), **90% coverage**, `ruff` + `mypy`
clean (156 source files); migrations `0001→0009` up/down/re-up verified; frontend typecheck
+ build (266.5 KB / 78.2 KB gz) + **13 unit + e2e** (Commander 4/4 + SOC 6/6; full e2e 54
passed, 2 pre-existing flaky passed on retry). DB-backed smoke validated against Postgres.

**All six agents verified (SVC-LLM offline — the default; deterministic, no egress):**

| Agent | Domain | Drives | Measured (smoke) |
|-------|--------|--------|------------------|
| A2 Identity | L1 AD/identity | `identity.run_scan` + findings | 10 findings, ~0.07s |
| A3 AppSec | L2 web/WAF | `websec.run_scan` + findings | 10 findings, ~0.32s |
| A4 SOC | L3 SIEM | preserved SOC triage core (alerts) | 10 findings, ~0.37s |
| A5 Phishing | L4 email | `phishing.run_scan` + flagged messages | 10 findings, ~4.4s |
| A6 Malware | L5 artifacts | `malware.run_scan` + verdict artifacts | 6 findings, ~0.74s |
| A1 Commander | orchestration | dispatches A2–A6, correlates | sweep: 46 findings, 1 cross-lab correlation |

- **A1 cross-lab sweep:** dispatched A2–A6 → **46 findings** aggregated, by-agent + by-verdict
  breakdown, **1 cross-lab correlation** (ATT&CK **T1110** shared by A2 + A4), 0 agent errors;
  persisted to `agent_runs`. Each finding carries validated **evidence references** and
  confidence; all persisted to `agent_findings` and audited.
- **Contract/limits:** every agent exposes `analyze(context)→AgentFinding[]`; per-agent findings
  capped (resource limit); failures isolated; cooperative time budget recorded.
- **Permission boundaries:** running an agent or a sweep requires the analyst role (viewer 403);
  agents call only approved lab analysis interfaces — no offensive actions.
- **Honesty caveats:** KI-039 (severity-mapped heuristic verdicts), KI-040 (cooperative, not
  preemptive, timeouts), KI-041 (agents analyse synthetic lab data). A4's prior functionality is
  preserved unchanged (its `/soc/*` API and tests still pass).

## Phase 10 — System Integration & Quality Validation — 2026-12-30

**Full recorded results: `docs/VALIDATION_REPORT.md` (and `GET /api/v1/reports/validation`).**

**Gates:** backend **146 tests pass** (13 new: reporting + security-regression), **90%
coverage**, `ruff` + `mypy` clean (163 source files); migrations `0001→0010` up/down/re-up
verified; frontend typecheck + build (272.5 KB / 79.4 KB gz) + **13 unit + e2e** (Reports
4/4; full e2e 59 passed, 1 pre-existing flaky passed on retry).

**MVP scorecard: 8 / 8 met** — events 11,325 (≥10k), rules 27 Sigma + 4 YARA (≥25), 5 labs,
6 agents, evidence-referenced findings, reproducible phishing F1 0.9091, peak RSS ~210 MiB,
1 unified e2e incident across 6 sources.

**Security control validation: 19 pass / 1 partial / 0 fail.** Partial = frontend
accessibility (ARIA present, no automated axe suite — KI-043), reported as a release caveat.

**Defensive security regression (new):** prompt-injection does not alter the deterministic
verdict; redaction strips injected secrets; the gateway never leaks the API key; agent/
report/triage writes require analyst; evidence-integrity mismatch is detected.

**Reporting (new):** live `/reports/*` API + Reports dashboard — platform validation report,
MVP + posture scorecard, ATT&CK coverage, per-lab/agent/incident reports with evidence,
severity classification, remediation priorities, generated reports persisted (`report_runs`)
and exported (Markdown + JSON) to the git-ignored `reports/generated/`, with print/PDF layout
and RBAC. All figures computed from live DB records — no fabrication.

**Release decision: CLEARED** — no unresolved critical security issue.
**Failed tests: none.** Unresolved: a11y automation (KI-043), posture-reflects-latest-scan
(KI-042), templated rationale unless LLM enabled (KI-036) — none critical.
