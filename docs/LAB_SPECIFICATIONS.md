# LAB_SPECIFICATIONS.md

**Phase:** 00 · **Date:** 2026-12-23 · **Status:** Draft for approval

Five labs (L1–L5). Every lab is **isolated**, runs on **synthetic data only**, and
emits normalized events into SVC-SIEM (FR-010). The enterprise digital twin
(SVC-TWIN) supplies the shared cast of users/hosts/services so telemetry is coherent
across labs. Defensive-only boundaries are in `SECURITY_POLICY.md`.

## 0. Shared model

```mermaid
graph TB
    TWIN["SVC-TWIN<br/>users, hosts, services, segments"] --> L1 & L2 & L3 & L4
    SYN["synthetic_data generators"] --> L1 & L2 & L4 & L5
    L1 & L2 & L3 & L4 & L5 -->|normalized events| SIEM[(SVC-SIEM)]
    SIEM --> A4
    L4 --> A5
    L5 --> A6
    L1 --> A2
    L2 --> A3
```

## L1 — Active Directory Security & Defense Lab · Agent A2 · **🟢 LIVE (Phase 05)**

- **Goal:** identity security monitoring and defensive investigation over a synthetic
  directory and prerecorded Windows/Sysmon telemetry.
- **Delivered (Phase 05, SVC-IDENTITY):** synthetic **user/group inventory**, privileged-
  account visibility + group-membership auditing (sprawl, stale/dormant, nested groups,
  risky service accounts), **password-policy assessment**, **GPO configuration review**
  (LM hash, NTLMv1, SMB signing, anonymous, delegation, auditing), authentication
  monitoring, **Kerberos/NTLM** analysis (NTLM usage, RC4 tickets), **account-lockout** and
  **unusual-login** detection (off-hours, privileged-to-workstation, external source),
  **privilege-change** monitoring, **identity risk scoring**, **incident timelines**,
  ATT&CK classification, defensive **remediation recommendations**, and **before/after**
  posture comparison. Live **L1 dashboard** at `/labs/l1`.
- **SIEM integration (ADR-0021):** Windows/Sysmon events are forwarded into SVC-SIEM via the
  existing parsers, correlated by host/user (shared asset identifiers), triggering the
  existing `win_*` / `sysmon_*` rules.
- **Windows VM (ADR-0020):** an isolated Windows/AD VM is **optional and deferred** —
  evaluated against RAM/storage/licensing; not stood up. L1 uses a synthetic AD inventory +
  prerecorded events (KI-020).
- **Events:** `authentication`, `iam` (account/privilege) categories.
- **Honesty:** identity risk and domain posture are heuristics over the synthetic domain
  (KI-019); detections validated on labelled synthetic events.
- **Scope / isolation:** synthetic `CORP.LOCAL`, no real directory/credentials; **no
  credential theft, privilege escalation, lateral movement or offensive workflows**.

## L2 — Web Application Security & WAF Defense Lab · Agent A3 · **🟢 LIVE (Phase 04)**

- **Goal:** web attack/defense telemetry, defensive configuration review and WAF
  evaluation.
- **Delivered (Phase 04, SVC-WEBSEC):** a defensive **web-security scan** over a declared
  synthetic app profile + synthetic HTTP transactions. Capabilities: HTTP request/response
  analysis, API inventory, HTTP error monitoring, security-header + TLS + session + authz
  review, request-anomaly detection, WAF decision classification + false-positive analysis,
  **PII masking validation**, sensitive-information exposure detection, application security
  **posture scoring**, **remediation tracking** with before/after reports, and security
  **regression** checks. Live **L2 dashboard** at `/labs/l2`.
- **SIEM integration (ADR-0018):** web traffic is forwarded into SVC-SIEM via the nginx
  (text) + WAF (structured) parsers, so it appears in the Event Explorer and triggers the
  existing `nginx_*` / `waf_*` rules.
- **Optional components (ADR-0017):** Nginx / ModSecurity / OWASP CRS are evaluated as
  **optional, opt-in local components** — not run live. The lab models CRS-style WAF
  decisions in synthetic fixtures; a live ModSecurity+CRS container is a later-phase option.
- **Events:** `web` category (request/response, WAF verdicts).
- **Honesty:** WAF effectiveness, posture and masking are heuristics over **labelled
  synthetic traffic** (KI-016/017/018) — not real-world efficacy claims.
- **Isolation / scope:** synthetic fixtures only; non-routable `*.local.test` hosts; no
  external targets, no exploitation, no control bypass.
- **Deferred (P2):** a live deliberately-vulnerable app behind a real WAF container.

## L3 — SIEM & SOC Log Monitoring Lab · Agent A4 · **reference lab (P0)**

- **Goal:** the integration backbone — prove ingest → index → detect → triage.
- **MVP (P0):** multi-source **synthetic log ingestion** into SVC-SIEM; detection
  rules raise alerts; A4 triages them; dashboard shows the loop.
- **Events:** all categories (consumes L1/L2/L4/L5 output + its own generators).
- **This lab is the MVP's spine** (FR-040) and the demo centerpiece.

## L4 — AI-Powered Phishing Simulation & Detection Lab · Agent A5 · **🟢 LIVE (Phase 06)**

- **Goal:** generate labelled **synthetic** phishing + benign corpora and detect them
  with an explainable CPU ML classifier.
- **Delivered (Phase 06, SVC-PHISH):** deterministic corpus generator (templated
  emails/URLs with ground-truth labels, SPF/DKIM/DMARC synthetic headers, lookalike
  domains, attachment metadata, "stealth" BEC cases) → dataset validation + quality
  assessment → header/URL/attachment + linguistic feature extraction → **TF-IDF + Logistic
  Regression** (explainable, classifier of record) **compared against Random Forest** →
  measured metrics on a **leakage-controlled held-out split** (accuracy, precision, recall,
  F1, ROC-AUC, confusion matrix, FPR/FNR, train time, inference latency) → explainable
  per-message risk scoring → dataset/model findings → remediation + before/after →
  model version registry + drift monitoring → predicted-phishing events to SVC-SIEM via the
  `email` source (ADR-0024). **L4 dashboard** at `/labs/l4`.
- **Leakage control:** exact-dup removal + train/test split by template group + vectorizer
  fit on train only + threshold tuned on a validation slice of train (ADR-0025).
- **Data:** synthetic-primary, committed; opt-in local external corpus adapter (ADR-0022).
- **Awareness:** a **local-only** awareness-exercise *simulation* — no email is ever sent.
- **Hard boundary:** **no real email is ever sent**; no real recipients; no credentials
  collected; no real brands used to deceive real people. "Simulation" = generating a
  dataset, not phishing anyone (SECURITY_POLICY, THREAT_MODEL).
- **Events:** `email` category + classification results.

## L5 — Isolated Malware Analysis Sandbox · Agent A6 · **🟢 LIVE (Phase 07, static)** / dynamic P2

- **Goal:** analyze file artifacts safely.
- **MVP (P0 static):** artifact intake into an **isolated, gateway-less** workspace;
  static analysis (hashes, type, strings, entropy, PE metadata, YARA) via A6. **No
  execution.** Bytes never leave L5 and are never committed.
- **Future (P2 dynamic):** detonation in a disposable KVM VM under the Detonation
  operating profile (HARDWARE §3, ARCH §6); network fully isolated; capture artifacts.
- **Events:** `file` category + static indicators.
- **Safety:** samples are researcher-supplied and handled only in L5; see
  `security_policies/` and KNOWN_ISSUES for handling rules.

## SVC-TWIN — Enterprise Digital Twin · P1 (model) / P2 (scenario engine)

- **Goal:** a small, coherent simulated enterprise that makes cross-lab telemetry
  believable and drives demo scenarios.
- **Model (P1, FR-045):** ~25 users, ~15 hosts, a handful of services, 2–3 network
  segments, an org chart and asset inventory, stored as `TWIN_ASSET`.
- **Scenario engine (P2, FR-046):** scripted attack→detection storylines (e.g.
  "phish → credential theft → lateral movement → alert → triage") that exercise
  multiple labs and agents end-to-end for the demonstration.
- **Enterprise vision (P3):** larger topologies, configurable org profiles, replay.

## Lab resource notes (NFR-001)

| Lab | MVP footprint | Heavy mode |
|-----|---------------|-----------|
| L1/L2/L4 | log/corpus generators (light) | vulnerable app / AD container (P2) |
| L3 | depends on SVC-SIEM store (heaviest steady service) | — |
| L5 | static analysis (light) | **KVM VM, Detonation profile only** |

Generators run on demand, not continuously, to protect the memory budget.
