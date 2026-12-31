# DEMO_SCRIPT.md — CyberSentinel AI

Two reproducible demonstrations. All data is **synthetic**; nothing touches real systems.
Companion: `docs/DEMONSTRATION_PLAN.md` (rehearsal plan). Deterministic via fixed seeds.

---

## A. Technical demonstration (≈ 12–15 min) — reproducible

**Setup (once):** stack up (`docs/INSTALLATION.md`), log in as an **admin** who is also allowed
to act as analyst. Steps use the dashboard; the equivalent API calls are shown in `()`.

| # | Step | Action | What to show |
|---|------|--------|--------------|
| 1 | Platform health | Open **Overview** | Live health; all nav sections "live" |
| 2 | Seed SIEM | **Admin → SIEM generate**, scale 1.0 (`POST /siem/generate {"scale":1.0}`) | ~11,325 events → alerts → incidents; detection over 27 Sigma rules |
| 3 | L1 Identity | **L1** → Scan baseline then tuned | AD/identity findings; posture before/after |
| 4 | L2 Web/WAF | **L2** → Scan | web attack + config findings; masking 0→100% story |
| 5 | L4 Phishing | **L4** → Scan tuned | LR vs RF leaderboard; explainable flagged messages; F1 0.9091 |
| 6 | L5 Malware | **L5** → Scan full | hashes/entropy/PE+signature/YARA; EICAR + packer → malicious; **no execution** |
| 7 | L3 SIEM/SOC | **SOC Dashboard / Incidents** | correlated incidents, ATT&CK mapping, timeline |
| 8 | Digital twin | **Digital Twin** → Seed (`POST /twin/seed`) | 100 employees / 122 assets on cybersentinel.test |
| 9 | **Unified incident** | Replay **CSE-SCN-01** (`POST /twin/scenarios/CSE-SCN-01/replay`) → open the incident | **ONE incident across email+identity+web+file+cloud** (shared attacker IP) |
| 10 | A4 triage | **SOC Agent (A4)** → Triage new alerts | deterministic verdict + evidence + rationale; alert→triaged + case note |
| 11 | **A1 sweep** | **AI Commander** → Run cross-lab sweep (`POST /agents/commander/sweep`) | all six agents dispatched; **cross-lab correlation** (e.g. ATT&CK T1110 across A2+A4) |
| 12 | Reports | **Reports** | MVP scorecard 8/8, posture, control matrix 19/1/0, **release CLEARED**; Export MD/JSON; Print/PDF |

**Headline result:** a single incident investigation that pulls together email, identity, web,
file-analysis and SIEM evidence, with six AI agents producing evidence-backed findings — all
reproducible from seeds, on one workstation, peak RSS ≈ 210 MiB.

**Reset between runs:** **Digital Twin → Reset scenarios** (`POST /twin/reset`) removes exactly
the scenario-injected events/alerts/incidents.

---

## B. Company-oriented demonstration (≈ 8–10 min) — business framing

**Audience:** security leaders / prospective adopters. Keep it outcome-focused.

1. **The problem (1 min).** Incidents span identity, web, email, endpoint and logs; siloed
   tooling makes correlation and evidence-tracing slow. Training/eval environments lack
   reproducible, safe data.
2. **What it does (2 min).** Show the **unified incident** (Demo A, step 9) and the **A1 sweep**
   (step 11): one screen that correlates five domains and explains each finding with evidence.
3. **Business benefits.**
   - *Reproducible & safe:* 100% synthetic data, no real PII, no egress by default — safe for
     classrooms, sandboxes and vendor demos.
   - *Transparent & auditable:* every verdict has deterministic features + evidence refs + an
     audit trail; reports export to Markdown/JSON/print-PDF.
   - *Low footprint:* runs on a single modest workstation (~210 MiB), open-source stack.
   - *Detection-engineering value:* 31 rules across Sigma/YARA, ATT&CK coverage reporting,
     before/after posture to measure control improvements.
4. **Defensive capabilities.** Five labs (identity, web/WAF, SIEM/SOC, phishing, static malware),
   centralized SIEM correlation, six AI analyst agents, enterprise digital twin.
5. **Deployment requirements.** Docker + Compose on one host; PostgreSQL; optional Anthropic API
   key for richer LLM rationales (off by default — the system is fully functional offline).
6. **Limitations (state plainly).** Research/education **MVP**; synthetic metrics are optimistic;
   posture/verdicts are heuristics; dynamic malware sandbox is future (P2); **not production-ready
   without independent validation** (`docs/KNOWN_ISSUES.md`, `docs/VALIDATION_REPORT.md`).
7. **Future integrations.** Peer-reviewed-dataset adapters, OpenSearch-backed SIEM at scale,
   dynamic sandbox, SSO/enterprise identity, SIEM/SOAR export connectors (`docs/DEVELOPMENT_ROADMAP.md`,
   `docs/COMMERCIALIZATION_STRATEGY.md`).

---

## C. Reproducibility notes
Seeds are fixed (SIEM `seed=7`/scenarios `20261220`/ML `1337`); fixtures are committed; the twin
catalog is deterministic. Expect identical structure across runs; absolute counts depend on the
chosen `scale`. If a figure differs, re-run with the documented seed/scale and reset first.
