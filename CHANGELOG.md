# Changelog

All notable changes to CyberSentinel AI. Format based on [Keep a Changelog]; this project
uses phased delivery (see `docs/DEVELOPMENT_ROADMAP.md`). Dates are ISO-8601.
All data is **synthetic**; this is a **defensive** research/education platform.

## [v1.0.0-mvp] — proposed (awaiting approval) · 2026-12-31

First MVP release candidate for academic evaluation. **Not production-ready without independent
validation.** Consolidates Phases 00–11.

### Added (platform capabilities)
- **5 laboratories (L1–L5):** Active Directory/identity, web-app/WAF, SIEM & SOC, AI phishing
  detection, static malware analysis — all over synthetic data.
- **Centralized SIEM:** ingest → normalize → dedup → detect (27 Sigma-subset rules) → correlate
  → incidents; MITRE ATT&CK coverage reporting.
- **6 AI agents (A1–A6):** deterministic analyzer + SVC-LLM rationale on a shared `AgentFinding`
  contract; A1 Commander orchestration + cross-lab correlation.
- **SVC-LLM gateway:** server-side, redacted, cost-guarded, **off by default** (deterministic
  offline/mock rationale; optional Anthropic Claude).
- **Enterprise digital twin (SVC-TWIN):** deterministic 100-employee org on `cybersentinel.test`;
  reproducible cross-lab incident scenarios with replay + precise reset.
- **Enterprise dashboard:** auth + RBAC + audit; live lab, SIEM, twin, agent and **Reports**
  views; print/PDF-ready reports with Markdown/JSON export.
- **Reporting & validation:** MVP scorecard, security-posture scorecard, 20-item control matrix,
  release-readiness gate, per-lab/agent/incident reports with evidence.
- **Release-prep docs** (Phase 11): project report, installation, user manual, developer guide,
  diagrams, demo script, viva Q&A, presentation outline, release notes, this changelog.

### Validation (measured, synthetic)
- MVP scorecard 8/8; 146 backend tests, 90% coverage; 13 FE unit + 59 e2e; migrations 0001→0010;
  control matrix 19 pass / 1 partial / 0 fail; **release gate CLEARED**. See
  `docs/VALIDATION_REPORT.md`.

### Security
- Defensive-only, synthetic-only, no real PII, no egress by default; secrets never committed
  (gitleaks in CI); no execution of files; static-only malware analysis.

---

## Phase history

- **[a0be999] Phase 10** (2026-12-30) — System integration & quality validation + enterprise
  reporting; release gate; defensive security-regression tests; backup/restore scripts.
- **[8a6a260] Phases 09 + 09B** (2026-12-30) — SVC-LLM gateway + A4 SOC agent; then all six
  agents A1–A6 with Commander orchestration and cross-lab correlation.
- **[d62ee90] Phase 08** (2026-12-29) — Enterprise Digital Twin (SVC-TWIN); unified cross-lab
  incident; asset inventory + twin dashboards.
- **[f4763a7] Phase 07** (2026-12-29) — L5 static malware analysis (yara-python/pefile/asn1crypto).
- **[ed677eb] Phase 06** (2026-12-29) — L4 AI phishing detection (scikit-learn, CPU-only).
- **[d3e6421] Phases 00–05** (2026-12-28) — foundation: docs/architecture, core API/DB/auth/RBAC/
  CI, dashboard, SIEM, L2 web/WAF, L1 AD/identity.
- **[d17b96b]** (2026-12-23) — repository scaffold.

[Keep a Changelog]: https://keepachangelog.com/en/1.1.0/
