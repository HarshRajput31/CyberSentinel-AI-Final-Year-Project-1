# AGENT_SPECIFICATIONS.md

**Phase:** 00 · **Date:** 2026-12-23 · **Status:** Draft for approval

Six agents (A1–A6). Every specialist agent follows one contract and the
**deterministic-core + LLM-explanation** pattern (FR-022). The LLM never provides
ground truth; it explains, summarizes and recommends on top of deterministic output.

## 1. Common agent contract

```python
# conceptual — not implemented in Phase 00
class AgentFinding(BaseModel):
    agent_id: str            # "A4"
    item_ref: str            # what was analyzed (alert id, email id, artifact hash)
    verdict: str             # e.g. "malicious" | "suspicious" | "benign"
    confidence: float        # 0.0–1.0 from the deterministic analyzer
    features: dict           # features / rule hits that drove the verdict
    rationale: str           # LLM explanation (human-readable)
    recommended_action: str
    evidence: list[dict]     # references into SVC-SIEM / artifacts
    model_meta: dict         # llm model, tokens, cache hit, latency
```

Contract: `analyze(context) -> AgentFinding` (FR-021). Every finding is persisted and
auditable (FR-028). LLM access only via SVC-LLM; no PII/secrets in prompts (FR-029).

```mermaid
graph LR
    IN[context/item] --> PRE[preprocess + enrich]
    PRE --> DET["deterministic analyzer<br/>(rules + CPU ML)"]
    DET --> SC[score + features]
    SC --> EXP["SVC-LLM: explain & recommend"]
    EXP --> OUT[AgentFinding -> SVC-DB + SVC-SIEM]
```

## 2. A1 — CyberSentinel Commander (orchestrator) · P0 · FR-020 · **🟢 LIVE (Phase 09B)**

- **Role:** classify the incoming request/alert, route to A2–A6, aggregate multiple
  findings, de-conflict, and produce a single summarized response for the user/API.
- **Inputs:** user submission (email/URL/artifact/alert id/free-text) or a SIEM alert.
- **Logic:** type/intent detection (deterministic rules first, LLM tie-break) →
  dispatch → collect → rank by confidence/severity → compose incident-level summary.
- **Does NOT** perform domain analysis itself; it only orchestrates.
- **Outputs:** aggregated `AgentFinding[]` + commander summary.

## 3. A2 — Identity Security Analyst (L1) · P1 · FR-026 · **🟢 LIVE (Phase 09B)**

- **Domain:** synthetic AD/identity & authentication telemetry.
- **Deterministic core:** rule checks (impossible travel, off-hours logon, brute
  force / lockout bursts, Kerberos anomalies, privileged-group changes) + simple
  anomaly scoring on logon features.
- **LLM layer:** explain which identity behaviours are suspicious and suggest
  containment (disable account, reset, review).
- **ATT&CK focus:** Credential Access, Lateral Movement, Persistence.

## 4. A3 — Application Security Analyst (L2) · P1 · FR-027 · **🟢 LIVE (Phase 09B)**

- **Domain:** synthetic web server / WAF telemetry.
- **Deterministic core:** signature + heuristic detection (SQLi, XSS, path traversal,
  anomalous request rate, suspicious user-agents), WAF-rule correlation.
- **LLM layer:** explain the likely attack class and recommend WAF rule / mitigation.
- **ATT&CK focus:** Initial Access, Execution (web).

## 5. A4 — SOC Intelligence Analyst (L3) · P0 · FR-025 · **🟢 LIVE (Phase 09)**

- **Domain:** SIEM alerts from all labs.
- **Deterministic core:** alert enrichment (stored-event IOC analysis, no external calls),
  duplicate detection (rule+entity signature), severity/verdict/confidence scoring from
  rule severity + correlation + IOC risk, recommended next action, alert→ATT&CK context.
- **LLM layer (SVC-LLM):** writes the triage rationale (what happened, why it matters).
  **Offline by default** — a deterministic rationale is used unless the Anthropic gateway
  is explicitly enabled; prompts are redacted (no secrets/PII). See ADR-0033/0034.
- **Output:** persisted `AgentFinding` (verdict/confidence/features/rationale/recommended_
  action/evidence/model_meta); advances the alert to `triaged` and adds a case note to the
  correlated incident. API: `/api/v1/soc/*`.
- **Primary MVP agent** — proves the end-to-end ingest→detect→triage loop.

## 6. A5 — Phishing Detection Analyst (L4) · P0 · FR-023 · **🟢 LIVE (Phase 09B)**

- **Domain:** synthetic email + URL corpora from L4.
- **Deterministic core:** CPU ML classifier (TF-IDF/logistic or gradient boosting on
  header/body/URL features) + URL/domain heuristics (lookalike, newly-seen, auth
  results SPF/DKIM/DMARC on synthetic headers). Outputs phish probability.
- **LLM layer:** explain the indicators in plain language and give user guidance.
- **Metric targets:** see TESTING_STRATEGY (precision/recall on held-out synthetic set).

## 7. A6 — Malware Analysis Agent (L5) · P0 static / P2 dynamic · FR-024/030 · **🟢 LIVE (Phase 09B, static)**

- **Domain:** artifacts dropped into the isolated L5 workspace.
- **Deterministic core (MVP, static):** hashing (MD5/SHA256), file-type/magic,
  string extraction, entropy, PE/section metadata, YARA rule matching. No execution.
- **LLM layer:** summarize static indicators into a risk narrative and map to likely
  family/behaviour **hypotheses** (clearly labelled as non-definitive).
- **P2 dynamic:** detonation in an isolated KVM VM, behaviour/network capture — only
  under the Detonation operating profile; never on the main network.

## 8. LLM usage policy (SVC-LLM) · FR-029 / NFR-011

- Single gateway; server-side API key; per-agent system prompts versioned in repo.
- **Inputs sanitized:** strip/stub secrets and any PII; send only synthetic/lab data.
- Token budget per call; prompt+response logged (for audit & eval); caching where
  possible to bound cost.
- Deterministic result is authoritative; if the LLM is unavailable the agent still
  returns a verdict with a degraded (no-rationale) finding.

## 9. Agent → lab → data mapping

| Agent | Lab | Signal source | Model type (MVP) |
|-------|-----|---------------|------------------|
| A1 | — | all | routing rules + LLM |
| A2 | L1 | AD/auth logs | rules + anomaly |
| A3 | L2 | web/WAF logs | signatures + heuristics |
| A4 | L3 | SIEM alerts | enrichment + clustering |
| A5 | L4 | email/URL corpus | CPU ML classifier |
| A6 | L5 | file artifacts | static analysis + YARA |
