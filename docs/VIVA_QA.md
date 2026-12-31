# VIVA_QA.md — CyberSentinel AI

Anticipated examiner questions with concise, honest answers. Every answer is backed by the
repository; no claims of production readiness are made.

### Scope & ethics
1. **What is CyberSentinel AI?** An integrated, AI-assisted **defensive** security platform:
   5 labs, centralized SIEM, enterprise digital twin, 6 AI agents and a dashboard, on one
   workstation, over **synthetic** data.
2. **Is this an offensive/hacking tool?** No. All offensive-looking capability (phishing,
   malware, attack emulation) exists only to *generate telemetry and evaluate detection* inside
   isolated labs on synthetic data. No real targets, no execution, no egress by default
   (`docs/SECURITY_POLICY.md`).
3. **Where does the data come from?** Deterministic synthetic generators + committed fixtures;
   a fictional enterprise on the reserved `cybersentinel.test` domain with RFC-5737 IPs. No real
   PII/credentials/malware.

### Architecture & design
4. **Walk through the architecture.** React/TS dashboard → FastAPI API → PostgreSQL; labs emit
   normalized events into the SIEM (ingest→detect→correlate→incident); agents read lab/SIEM data
   and emit findings; the twin drives scenarios. See `docs/SYSTEM_ARCHITECTURE.md`, `DIAGRAMS.md`.
5. **Why one shared pattern per lab?** Consistency and testability: schema→analyzers→scan→
   siem_bridge→remediation→synthetic→fixtures, one migration per phase.
6. **How do five labs become one incident?** Scenario events share an entity (the attacker IP);
   the SIEM correlation groups alerts by entity key (ip>user>host) into a single incident across
   email/identity/web/file/SIEM (ADR-0031; `DIAGRAMS.md` §4).

### AI agents & LLM
7. **What makes the agents "AI"?** Each pairs a **deterministic analyzer** (the decision) with an
   **LLM reasoning layer** (the rationale) under a shared `AgentFinding` contract (FR-021/022).
8. **Does it depend on an external LLM?** No. The SVC-LLM gateway is **off by default**; a
   deterministic offline "mock" rationale is used unless an API key is configured. The decision
   never depends on the LLM.
9. **How do you prevent prompt injection / data leakage?** The decision is deterministic
   (injection in text can't flip a verdict); prompts are **redacted** (no secrets/PII), size- and
   token-capped, and only metadata is logged (ADR-0033/0034; `test_security_regression.py`).
10. **What does A1 the Commander do?** Orchestrates A2–A6 (not domain analysis itself),
    aggregates findings, isolates failures/timeouts, and correlates cross-lab by shared entity or
    ATT&CK technique (ADR-0036).

### Detection & ML
11. **How are detections written?** A Sigma-subset rule engine (27 rules) + YARA (4 rules) for
    static files; rules are ATT&CK-tagged for coverage reporting.
12. **Describe the phishing ML.** TF-IDF + Logistic Regression (explainable, classifier of
    record) vs Random Forest; leakage controlled by template-group split; metrics measured on a
    held-out split (ADR-0025). F1 ≈ 0.9091, reproducible.
13. **Malware analysis — do you run samples?** No — **static only**: hashes, entropy, PE +
    signature metadata, strings/IOCs, YARA, prerecorded behaviour. EICAR is assembled at runtime
    and never committed. Dynamic sandbox is future P2.

### Quality, honesty, limitations
14. **How is it tested?** 146 backend tests (90% cov), 13 FE unit + 59 e2e, migration round-trips,
    defensive security-regression, controlled performance. `docs/TESTING_STRATEGY.md`,
    `VALIDATION_REPORT.md`.
15. **Are the numbers real?** Yes — measured, not fabricated; failures are not suppressed. But
    synthetic corpora are largely separable, so scores are **optimistic vs real-world**
    (KI-021/026); posture/verdicts are documented heuristics.
16. **Is it production-ready?** No. It is a research/education **MVP**; production use requires
    independent validation. The release gate blocks only on unresolved critical security issues
    and is currently *cleared* with one accessibility caveat.
17. **Biggest limitations?** Synthetic/optimistic metrics, heuristic posture, templated LLM
    rationale unless enabled, no dynamic sandbox, no automated a11y suite (`docs/KNOWN_ISSUES.md`).

### Operations & engineering
18. **Resource footprint?** Peak process RSS ≈ 210 MiB; CPU-only ML; LLM is API-based/opt-in;
    fits the 4-core/15-GiB workstation budget (NFR-001).
19. **How do you keep secrets out of git?** `.env*`, keys, model blobs, samples and backups are
    git-ignored; CI runs gitleaks; the API key is env-only with an empty placeholder (verified).
20. **How do you ensure reproducibility?** Fixed seeds, committed fixtures, deterministic twin
    catalog, idempotent ingest/migrations, and a precise scenario reset.
21. **What would you build next?** Dynamic sandbox, peer-reviewed datasets, a11y automation,
    SIEM/SOAR export connectors, SSO, and horizontal scale via SVC-QUEUE/OpenSearch.
