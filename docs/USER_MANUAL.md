# USER_MANUAL.md — CyberSentinel AI

A guide to using the enterprise dashboard. All data is **synthetic**; the platform is
**defensive** and performs no actions against real systems.

## 1. Roles (RBAC)

| Role | Can do |
|------|--------|
| **viewer** | Read all dashboards, reports, findings, incidents |
| **analyst** | Everything a viewer can, **plus** run scans, triage, agent sweeps, generate reports, replay twin scenarios |
| **admin** | Everything, plus user management, SIEM generate, twin seed/reset |

Log in with the bootstrap admin (created on first run if `BOOTSTRAP_ADMIN_PASSWORD` was set),
then create additional users under **Administration → User Management**.

## 2. Navigation

- **Overview / SOC Dashboard / Security Posture** — platform health, alerts, posture.
- **Operations:** Event Explorer, Alerts, Incidents, Detection Rules, **Asset Inventory**,
  **Digital Twin**, **Reports**.
- **AI:** **AI Commander (A1)**, **SOC Agent (A4)**.
- **Laboratories:** L1 Active Directory · L2 Web/WAF · L3 SIEM/SOC · L4 Phishing · L5 Malware.
- **Administration:** Users, Audit Log, System Resources, Settings.

## 3. Common workflows

### 3.1 Generate telemetry & detections (admin/analyst)
1. **Admin → SIEM generate** (or `POST /api/v1/siem/generate`) to create ~11k synthetic events
   that exercise every detection rule. Alerts and incidents appear under **Alerts/Incidents**.

### 3.2 Run a laboratory scan (analyst)
1. Open a lab (e.g. **L4 Phishing**). Click **Scan tuned** (or baseline).
2. Review posture, model comparison, flagged items, findings and remediation.
   Each lab shows an explainable, evidence-backed result; metrics are measured on synthetic data.

### 3.3 Triage with the SOC agent A4 (analyst)
1. **AI → SOC Agent (A4)** → **Triage new alerts**.
2. Each finding shows verdict, confidence, the deterministic features, a rationale (offline or
   LLM), a recommended action and links to the incident. The alert advances to *triaged*.

### 3.4 Cross-lab sweep with the Commander A1 (analyst)
1. **AI → AI Commander** → **Run cross-lab sweep**.
2. A1 dispatches A2–A6, aggregates findings and shows **cross-lab correlations** (shared entity
   or ATT&CK technique) plus ranked top findings.

### 3.5 Digital twin & a unified incident (admin/analyst)
1. **Operations → Digital Twin**. If not seeded, an admin clicks **Seed twin** (100 employees).
2. Pick a scenario (e.g. *Finance BEC*) → **Replay**. Open the resulting **unified incident**:
   one incident spanning email + identity + web + file + SIEM/cloud. **Reset scenarios** clears it.

### 3.6 Reports (viewer read; analyst generate/export)
1. **Operations → Reports** shows the system validation report: release readiness, MVP
   scorecard, per-lab posture, ATT&CK coverage, the control matrix and remediation priorities.
2. Analysts can **Export Markdown/JSON** or **Print / PDF**. Per-lab, per-agent and incident
   reports are available via the API (`/api/v1/reports/*`).

## 4. Interpreting results honestly

- Every entity/event is **synthetic**; synthetic corpora are largely separable, so scores are
  **optimistic** versus real-world data.
- Posture and verdicts are **documented heuristics**, not benchmarks (see `docs/KNOWN_ISSUES.md`).
- The LLM rationale is a **deterministic template** unless the gateway is explicitly enabled.
- Confirmed findings, synthetic data and unresolved issues are labelled separately in reports.

## 5. Safety

Nothing here sends email, touches real systems, executes malware, or collects real data. The
only optional external call is the opt-in Anthropic LLM gateway (off by default).
