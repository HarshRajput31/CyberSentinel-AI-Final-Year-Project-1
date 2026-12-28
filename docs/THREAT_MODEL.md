# THREAT_MODEL.md

**Phase:** 00 · **Date:** 2026-12-23 · **Status:** Draft for approval

Two perspectives: **(A)** threats *to* the CyberSentinel platform itself (protect the
tool), and **(B)** the adversary telemetry the platform is built to *detect* (the
labs' subject matter). Method: STRIDE for (A); MITRE ATT&CK mapping for (B).

## 1. System decomposition & trust boundaries

```mermaid
graph TB
    subgraph TB1["Trust boundary: operator browser"]
        U[Analyst]
    end
    subgraph TB2["Trust boundary: app network"]
        WEB[SVC-WEB]; API[SVC-API]; DB[(SVC-DB)]; Q[SVC-QUEUE]; SIEM[(SVC-SIEM)]; LLM[SVC-LLM]
    end
    subgraph TB3["Trust boundary: lab network"]
        L1;L2;L3;L4;TWIN
    end
    subgraph TB4["Trust boundary: isolated (no egress)"]
        L5
    end
    U -->|TLS/JWT| WEB --> API
    API --> DB & Q & SIEM
    Q --> LLM -->|only egress| EXT[Claude API]
    L1 & L2 & L3 & L4 --> SIEM
    L5 -. one-way drop .-> API
```

Boundaries: browser↔API (auth), app↔labs (events only), app↔L5 (one-way artifact
drop), LLM↔internet (sole egress).

## 2. (A) STRIDE — threats to the platform

| # | Threat (STRIDE) | Vector | Mitigation | Req |
|---|-----------------|--------|-----------|-----|
| T1 | **S**poofing | stolen/forged token | short-lived JWT, refresh, rate-limited login | FR-002,NFR-003 |
| T2 | **T**ampering | malicious event/artifact payload | schema validation, size/type limits, quarantine | FR-010,NFR-003 |
| T3 | **R**epudiation | disputed action | audit log of user + agent actions | FR-007 |
| T4 | **I**nfo disclosure | secrets in git/logs/prompts | git-ignore, env-only keys, prompt sanitization | SEC-POL,FR-029 |
| T5 | **D**oS | ingest flood / expensive agent calls | rate limits, async queue, token budgets | FR-005,NFR-011 |
| T6 | **E**oP | RBAC bypass | server-side authz on every route | FR-003 |
| T7 | **Malware escape** (L5) | sample executes / reaches network | no execution (MVP), gateway-less net, non-root containers | NFR-002,FR-042 |
| T8 | **LLM prompt injection** | lab/event text manipulates agent | treat events as data, deterministic verdict is authoritative, model output never auto-executed | FR-022,FR-029 |
| T9 | **Supply chain** | malicious dependency | pinned deps, scanning in CI, least-privilege | NFR-003 |
| T10 | **Resource exhaustion** | heavy profiles run together | operating-profile rule (KI-001), mutually exclusive | NFR-001 |

### Prompt-injection note (T8)
Because agents ingest attacker-shaped content (phishing bodies, web payloads, strings
from malware), SVC-LLM input is **untrusted**. The deterministic analyzer produces the
verdict; the LLM only explains. Model output is rendered as text, never executed, and
never used to drive privileged actions automatically.

## 3. (B) ATT&CK coverage the labs/agents target (detection scope)

| Tactic | Example techniques | Lab/Agent |
|--------|--------------------|-----------|
| Initial Access | T1566 Phishing; T1190 Exploit public-facing app | L4/A5; L2/A3 |
| Execution | T1059 Command/scripting (emulated telemetry) | L3/A4 |
| Persistence | T1098 Account manipulation | L1/A2 |
| Credential Access | T1110 Brute force; T1558 Kerberos | L1/A2 |
| Lateral Movement | T1021 Remote services | L1/A2, L3/A4 |
| Defense Evasion | T1027 Obfuscated files (static indicators) | L5/A6 |
| Command & Control | detected via SIEM correlation (telemetry only) | L3/A4 |

Coverage is tracked as a dashboard (FR-014) and grows with detection rules. All
technique telemetry is **synthetic and pre-scripted** — the project detects these, it
does not perform them against real targets.

## 4. Residual risks & acceptance

| Risk | Status |
|------|--------|
| L5 dynamic detonation (P2) raises escape risk | deferred; gated behind isolated KVM design + review before build |
| LLM cost/data leakage | mitigated by gateway sanitization + budgets; audited |
| Single-node = single point of failure | accepted for MVP (not production); HA is P3 |

Residual risks are logged in KNOWN_ISSUES and revisited each phase.
