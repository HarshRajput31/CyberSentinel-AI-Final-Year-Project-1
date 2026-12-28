# SECURITY_POLICY.md

**Phase:** 00 · **Date:** 2026-12-23 · **Status:** Draft for approval

CyberSentinel AI is a **defensive** security platform. This policy is a hard boundary
on what the project may and may not do. It binds all code, labs, agents and the
assistant. When in doubt, the restrictive reading wins.

## 1. Purpose & authorized use

- Permitted: defensive security research, detection engineering, SOC training, and
  education — **entirely within the isolated labs on synthetic data**, on the owner's
  own workstation.
- The platform exists to **generate telemetry and build/evaluate detections**, not to
  attack anyone.

## 2. Hard prohibitions (never, regardless of request)

1. **No real targets.** No scanning, exploitation, phishing or traffic against any
   system, network, domain, inbox or person the project does not own and isolate.
2. **No real phishing.** L4 never sends email, never uses real recipients, and never
   impersonates a real brand/person to deceive a real human. It builds labelled
   **datasets** only.
3. **No malware egress.** L5 samples never execute on the host, never touch a network
   with a gateway, and never leave the isolated workspace. No sample is committed,
   uploaded or shared.
4. **No real data.** No real PII, credentials, customer data or production logs enter
   any lab, the DB, the SIEM, or an LLM prompt. Synthetic only (NFR-009).
5. **No weaponization.** The project does not build, improve, or distribute offensive
   tooling, evasion/anti-detection techniques, or attack infrastructure. Attack
   *emulation* exists only as pre-scripted, isolated telemetry generators.
6. **No credential/secret handling in the open.** Secrets never enter git, logs, the
   DB, prompts, or the dashboard.

## 3. Data handling

| Data class | Rule |
|-----------|------|
| Synthetic lab data | allowed; clearly labelled synthetic; may be committed as fixtures |
| Malware artifacts (L5) | isolated storage only; metadata+hash in DB; **never committed** |
| Capture files (pcap/har) | git-ignored; pruned; never leave host |
| VM disk images | git-ignored; never committed |
| Secrets / keys | env files only, git-ignored; rotated; never logged |
| LLM prompts/responses | logged for audit **after** PII/secret stripping (FR-029) |

Enforced by `.gitignore` (already excludes `.env*`, `*.pem`, `*.key`, `*.iso`,
`*.qcow2`, `*.pcap`, `*.har`, `secrets/`, `data/private/`, `reports/generated/`).

## 4. Isolation controls (NFR-002)

- Each lab on its own Docker network; L5 on a **gateway-less** network (no egress).
- Only SVC-LLM may reach the internet (to the Claude API); all other egress denied by
  default.
- Cross-network paths limited to the normalized event flow and the L5 one-way
  artifact drop.
- A documented teardown destroys lab state between runs.

## 5. Application security (NFR-003)

- AuthN: hashed passwords (argon2/bcrypt), short-lived JWT + refresh.
- AuthZ: server-side RBAC on every endpoint (`admin/analyst/viewer`).
- Input validation (Pydantic), upload size/type limits + quarantine for L5.
- TLS for any non-localhost exposure; CORS restricted to the dashboard origin.
- Dependency pinning + vulnerability scanning in CI; least-privilege containers
  (non-root, read-only FS where possible, dropped capabilities).
- Rate limiting on auth and agent-analyze endpoints.

## 6. LLM safety (SVC-LLM)

- Server-side key only; never shipped to the browser.
- Prompt sanitization strips secrets/PII; only synthetic/lab content is sent.
- Token budgets + caching bound cost (NFR-011); responses are treated as untrusted
  text (no auto-execution of model output).

## 7. Responsible disclosure & legality

- All activity stays on the owner's workstation within the labs. Nothing in this
  project authorizes testing against third parties. Any future real-world engagement
  would require separate, explicit, written authorization and is out of scope here.

## 8. Assistant obligations

The assistant must refuse or redirect any request that would cross §2, even if framed
as a test, demo, or "just this once," and must flag when a requested feature drifts
from defensive to offensive. Security-relevant decisions are logged in DECISION_LOG.
