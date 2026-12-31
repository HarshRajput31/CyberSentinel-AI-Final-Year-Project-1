# PROJECT_REPORT.md — CyberSentinel AI

**Final Year Project 1 · Academic report** · Owner: Harsh Santosh Rajput · 2026-12-31
This report consolidates the academic deliverables. Detailed specifications live in the
companion documents referenced throughout (`docs/`). All data in the system is **synthetic**;
this is a **defensive** security research/education platform.

---

## 1. Abstract

CyberSentinel AI is an integrated, AI-assisted **defensive** cybersecurity platform that runs
on a single modest workstation. It unifies **five security laboratories** (Active Directory /
identity, web-application / WAF, SIEM & SOC, AI phishing detection, static malware analysis), a
**centralized SIEM** (ingest → normalize → detect → correlate → incident), an **enterprise
digital twin** (a synthetic 100-employee organization on the reserved domain
`cybersentinel.test`), and **six AI analyst agents** (A1 Commander + A2–A6 specialists) that
pair a deterministic analyzer with a server-side LLM reasoning layer. The platform demonstrates
end-to-end detection engineering and a **unified cross-laboratory incident** correlated from
email, identity, web, file-analysis and SIEM telemetry. All analysis is performed on synthetic
data; no real systems, inboxes, credentials or live malware are involved.

## 2. Problem statement

Security teams must correlate signals across many domains (identity, web, email, endpoint,
logs) to understand an incident, yet lab/education environments usually provide siloed tools,
non-reproducible data, and little traceability between a detection and the evidence behind it.
Commercial SOC stacks are heavy and cloud-dependent. There is a need for a **reproducible,
self-contained, defensive** platform that (a) generates realistic synthetic telemetry across
domains, (b) applies transparent, testable detection logic, (c) correlates cross-domain
activity into a single incident, and (d) explains findings with evidence — all within a modest
hardware budget and without handling real sensitive data.

## 3. Objectives

1. Build five isolated, synthetic-data laboratories emitting normalized telemetry (FR-026/027/
   040/041/042/043/044).
2. Provide a centralized SIEM with ingest, detection rules, correlation and incident
   management (FR-010–014).
3. Implement six AI agents with a deterministic core + explainable LLM rationale and an
   evidence-backed finding contract (FR-020/021/022/025/028/029).
4. Model an enterprise digital twin and drive **reproducible cross-lab incident scenarios**
   (FR-045).
5. Deliver an enterprise dashboard, authentication/RBAC, auditing and reporting (FR-002/003/
   007/050–054).
6. Meet the MVP targets honestly on a single workstation (NFR-001/002/003/005) and validate the
   whole system (Phase 10).

## 4. Literature review (verified references)

This is an engineering project that **implements established standards and tools**; the
references below are canonical and independently verifiable at their official sources.

| # | Reference | Used for |
|---|-----------|----------|
| R1 | **MITRE ATT&CK** — attack.mitre.org | Technique/tactic tagging of detections, coverage reporting |
| R2 | **NIST SP 800-61r2**, *Computer Security Incident Handling Guide* — csrc.nist.gov | Incident lifecycle / triage model (A4, incidents) |
| R3 | **NIST Cybersecurity Framework (CSF) 2.0** — nist.gov/cyberframework | Defensive control framing |
| R4 | **OWASP Top 10 (2021)** — owasp.org/Top10 | L2 web-app weakness classes, WAF rules |
| R5 | **Sigma** detection-rule format — github.com/SigmaHQ/sigma | SIEM detection-rule subset |
| R6 | **YARA** — virustotal.github.io/yara | L5 static malware rule matching |
| R7 | **EICAR Anti-Malware Test File** — eicar.org | Harmless AV detection-pipeline verification |
| R8 | Pedregosa et al. (2011), *Scikit-learn: Machine Learning in Python*, JMLR 12:2825–2830 | L4 CPU-only ML (LogReg/RF, TF-IDF) |
| R9 | Salton & Buckley (1988), *Term-weighting approaches in automatic text retrieval*, IP&M 24(5) | TF-IDF features for phishing text |
| R10 | **SPF/DKIM/DMARC** — RFC 7208 / RFC 6376 / RFC 7489 | Email-authentication interpretation (L4) |
| R11 | **RFC 5737** (documentation IPv4) & **RFC 6761** (special-use `.test` domain) | Safe synthetic addressing (twin) |
| R12 | **Anthropic Claude API** — docs.anthropic.com | SVC-LLM reasoning layer (server-side) |

No fabricated or unverifiable citations are used. Academic extensions (peer-reviewed phishing/
malware-ML surveys) are noted as **future** literature work in §9.

## 5. Feasibility analysis

- **Technical:** Achieved on the target workstation (4 cores, 15 GiB RAM, no usable GPU). ML is
  CPU-only (scikit-learn); LLM inference is API-based and **off by default**; the heavy L5 VM is
  P2/deferred (static analysis only in the MVP). Measured peak RSS ≈ **210 MiB**. See
  `docs/HARDWARE_ASSESSMENT.md`, `docs/SYSTEM_ARCHITECTURE.md` (Resource Budget).
- **Economic:** Open-source stack (Python/FastAPI, React, PostgreSQL, scikit-learn, YARA);
  optional paid dependency is the Anthropic API, which is opt-in. Runs on one machine.
- **Operational:** Docker-first; reproducible via seeds and committed fixtures; deterministic
  scenario replay + reset.
- **Legal/ethical:** Defensive-only, synthetic-only, no real PII, no egress except the opt-in
  LLM gateway; see `docs/SECURITY_POLICY.md`.

## 6. Requirements

Full functional/non-functional requirements and the requirements-traceability matrix (RTM,
requirement → component → test case) are in **`docs/SOFTWARE_REQUIREMENTS.md`**.

## 7. Methodology

- **Implementation:** phased delivery with approval gates (`docs/DEVELOPMENT_ROADMAP.md`);
  documentation-as-source-of-truth; decisions recorded as ADRs (`docs/DECISION_LOG.md`).
  Backend Python 3.12 + FastAPI + SQLAlchemy + Alembic + PostgreSQL; frontend React + TS + Vite.
  Each lab follows the same module pattern (schema → analyzers → scan → siem bridge →
  remediation → synthetic → fixtures) with one Alembic migration per phase.
- **Testing:** unit + integration (pytest), dashboard e2e (Playwright), defensive security
  regression, and controlled performance measurement. Strategy in `docs/TESTING_STRATEGY.md`.

## 8. Evaluation results (actual)

Full record: **`docs/VALIDATION_REPORT.md`** and `docs/TEST_RESULTS.md`. Summary (measured):

| MVP target | Result |
|---|---|
| ≥ 10,000 synthetic events | 11,325 generator capacity @ scale 1.0 ✅ |
| ≥ 25 detection rules | 27 Sigma + 4 YARA = 31 ✅ |
| 5 laboratories | L1–L5 live ✅ |
| 6 AI agents | A1–A6 live ✅ |
| Evidence refs for AI findings | validated `evidence[]` on every finding ✅ |
| Reproducible phishing eval | LR F1 0.9091 == 0.9091 ✅ |
| Stable resources | peak RSS ≈ 210 MiB ✅ |
| E2E incident demo | 1 unified incident across 6 sources ✅ |

Quality gates: **146 backend tests, 90% coverage**, ruff + mypy clean (163 files), migrations
`0001→0010` up/down/re-up; frontend 13 unit + 59 e2e. Control validation: **19 pass / 1 partial
/ 0 fail**; **release gate CLEARED**. Metrics are measured on **synthetic** data and are
optimistic versus real-world conditions.

## 9. Known limitations

See `docs/KNOWN_ISSUES.md` (KI-001…044). Headline limitations: synthetic corpora are largely
separable so ML/detection metrics are optimistic (KI-021, KI-026); posture/verdicts are
documented heuristics, not benchmarks (KI-024/029/037/039/042); the LLM rationale is templated
unless the gateway is explicitly enabled (KI-036); the L5 dynamic VM sandbox is deferred to P2
(KI-030); frontend accessibility has ARIA but no automated axe suite (KI-043).
**This is a research/education MVP; production readiness requires independent validation.**

## 10. Future enhancements

Dynamic malware sandbox (P2), peer-reviewed-dataset adapters for L4/L5, automated accessibility
testing, richer A1 orchestration (LLM tie-break routing), SVC-QUEUE async workers at scale, and
OpenSearch-backed SIEM for larger volumes. See `docs/DEVELOPMENT_ROADMAP.md` §MVP-vs-future.

## 11. Commercial applications

Summarized here; full analysis in **`docs/COMMERCIALIZATION_STRATEGY.md`**. Target uses:
security education/training labs, detection-engineering sandboxes, SOC-analyst upskilling,
and a reproducible demo environment for defensive tooling. Business benefits: self-contained,
reproducible, no real data, transparent/auditable findings, modest footprint.
