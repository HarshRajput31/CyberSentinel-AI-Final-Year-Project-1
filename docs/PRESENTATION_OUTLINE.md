# PRESENTATION_OUTLINE.md — CyberSentinel AI

A ~15-slide deck for academic evaluation (≈ 15 min + live demo + viva). Keep claims honest;
label everything synthetic; do not claim production readiness.

| # | Slide | Key points | Backing |
|---|-------|-----------|---------|
| 1 | Title | CyberSentinel AI — integrated **defensive** security platform; FYP-1; Harsh Santosh Rajput | — |
| 2 | Problem | Cross-domain incidents are hard to correlate; labs lack safe, reproducible data | PROJECT_REPORT §2 |
| 3 | Objectives | 5 labs, SIEM, 6 agents, digital twin, dashboard, honest MVP on one workstation | PROJECT_REPORT §3 |
| 4 | Solution overview | One diagram: labs → SIEM → correlation → incident; agents + twin | SYSTEM_ARCHITECTURE, DIAGRAMS |
| 5 | Architecture | C4 context/container; FastAPI + PostgreSQL + React; defensive boundaries | SYSTEM_ARCHITECTURE |
| 6 | Labs L1–L5 | What each detects; synthetic telemetry; static-only malware | LAB_SPECIFICATIONS |
| 7 | SIEM & correlation | ingest→detect(Sigma)→correlate→incident; ATT&CK coverage | DATABASE_DESIGN, coverage |
| 8 | AI agents A1–A6 | deterministic decision + LLM rationale; evidence + confidence; A1 orchestration | AGENT_SPECIFICATIONS |
| 9 | SVC-LLM safety | off by default, redaction, metadata-only logging, injection-resistant | ADR-0033/0034 |
| 10 | Digital twin | 100 employees on cybersentinel.test; reproducible scenarios | PROJECT_REPORT, twin |
| 11 | **Unified incident** (demo hook) | one incident across email+identity+web+file+SIEM | DEMO_SCRIPT A/9 |
| 12 | Results (measured) | MVP 8/8; 146 tests/90% cov; release CLEARED | VALIDATION_REPORT |
| 13 | Limitations (honest) | synthetic/optimistic; heuristics; no dynamic sandbox; not production-ready | KNOWN_ISSUES |
| 14 | Commercial & future | education/SOC-training/detection sandbox; future integrations | COMMERCIALIZATION_STRATEGY |
| 15 | Live demo + Q&A | run Demo A (and B if business audience) | DEMO_SCRIPT, VIVA_QA |

**Live-demo tips:** pre-seed SIEM + twin before the session; keep the unified incident and the
A1 sweep as the two "wow" moments; have the Reports page open to show the cleared release gate;
if asked for honesty, cite `docs/VALIDATION_REPORT.md` and `docs/KNOWN_ISSUES.md`.
