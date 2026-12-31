# Release Notes — CyberSentinel AI v1.0.0-mvp (proposed)

**Status:** release candidate for **academic evaluation** · **awaiting owner approval** ·
2026-12-31 · proposed tag **`v1.0.0-mvp`** (not yet created/pushed).

> **Not production-ready.** This is a research/education MVP. All data is **synthetic**, the
> platform is **defensive**, and production use requires **independent validation**.

## What this release is
An integrated, AI-assisted defensive security platform that runs on a single modest workstation:
**five laboratories** (identity, web/WAF, SIEM/SOC, phishing, static malware), a **centralized
SIEM**, an **enterprise digital twin**, **six AI agents** (A1 Commander + A2–A6), and an
**enterprise dashboard** with reporting — demonstrating a **unified cross-laboratory incident**
and evidence-backed AI findings.

## Highlights
- One incident correlated from email + identity + web + file-analysis + SIEM/cloud telemetry.
- Six AI agents pairing a deterministic decision with an explainable (offline-by-default) LLM
  rationale; A1 cross-lab orchestration.
- Honest, measured validation: **MVP scorecard 8/8**, **release gate CLEARED**, 146 backend
  tests (90% coverage), 13 FE unit + 59 e2e.

## Measured results (synthetic)
≥10k event capacity (11,325), 31 detection rules (27 Sigma + 4 YARA), 5 labs, 6 agents,
reproducible phishing F1 0.9091, peak RSS ≈210 MiB, 1 unified incident. Full record:
`docs/VALIDATION_REPORT.md`.

## Known limitations
Synthetic metrics are optimistic vs real-world; posture/verdicts are documented heuristics; the
LLM rationale is templated unless the gateway is enabled; the dynamic malware sandbox is future
(P2); frontend accessibility lacks an automated axe suite. See `docs/KNOWN_ISSUES.md`.

## Install & demo
`docs/INSTALLATION.md` · `docs/USER_MANUAL.md` · `docs/DEMO_SCRIPT.md` (technical + company
demos) · `docs/PROJECT_REPORT.md` (academic report).

## Security & privacy
Defensive-only; synthetic-only; no real PII; no network egress except the opt-in Anthropic LLM
gateway (off by default). Secrets are never committed (gitleaks in CI). No file execution;
malware analysis is static only.

## Upgrade / compatibility
Initial MVP; no prior public release. Database schema is at Alembic revision `0010`.

## Credits
Owner/developer: Harsh Santosh Rajput. Built with FastAPI, React/TypeScript, PostgreSQL,
scikit-learn, YARA/pefile/asn1crypto, and (optional) Anthropic Claude.
