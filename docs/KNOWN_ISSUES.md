# KNOWN_ISSUES.md

Open risks, constraints and defects. Each has an owner, impact, mitigation and
fallback. Updated every phase. (Phase 00: these are forward-looking risks, not
defects — no code exists yet.)

| ID | Title | Sev | Impact | Mitigation / Fallback | Status |
|----|-------|-----|--------|------------------------|--------|
| **KI-001** | Memory budget contention | High | SIEM store + L5 VM + agents can exceed 15 GiB | Operating profiles (ARCH §6): Core vs Detonation are mutually exclusive; generators run on demand; TC-090 enforces ≤~12 GiB | Open (mitigated by design) |
| **KI-002** | SIEM store footprint | High | OpenSearch may blow the RAM budget | **Resolved (Phase 03):** PostgreSQL chosen as the event store (ADR-0014); no OpenSearch dependency. Full stack stays well under budget. | Closed |
| **KI-003** | KVM access for malware detonation | Med | `/dev/kvm` present but qemu/libvirt not installed; user not in `kvm`/`libvirt` group; dynamic analysis needs it | MVP is static-only (ADR-0008); install + group-add in Phase 01 if P2 pursued; else stay container-only | Open (deferred to P2) |
| **KI-004** | LLM cost & latency | Med | API calls add cost and can exceed 30 s target | Token budgets, prompt caching, batch where possible; deterministic verdict works without LLM (ADR-0004); TC-093 | Open (mitigated) |
| **KI-005** | No usable GPU | Med | No local LLM / deep-learning models | CPU-only ML (scikit-learn, small models); LLM via API (ADR-0005) | Accepted (by design) |
| **KI-006** | Single point of failure | Low | One node, no HA | Accepted for MVP; HA is P3 | Accepted |
| **KI-007** | Malware-escape risk (L5) | High (if dynamic) | Sample could execute/escape | MVP: no execution + gateway-less network (NFR-002, T7); dynamic design reviewed before build | Open (deferred) |
| **KI-008** | Prompt injection via lab content | Med | Attacker-shaped text reaches SVC-LLM | Events are data; verdict is deterministic; output never executed (T8) | Open (mitigated by design) |
| **KI-009** | Git identity mismatch | Low | Repo git email (`Harsh187100@…`) differs from session account email | Cosmetic; confirm desired commit identity with owner before first commit | Open |
| **KI-010** | Disk growth (indices/images/VMs) | Low | 65 GB free could fill with indices, images, VM disks, pcaps | Retention/rollover (FR-015); VM disks & pcaps git-ignored and pruned | Open (mitigated) |
| **KI-011** | Host port 8000 already in use | Low | Another project (`finalyearproject-api-1`) occupied `127.0.0.1:8000` during Phase 01 validation, so validation ran on API_PORT=8010/WEB_PORT=5183 | `.env` ports are configurable; committed template keeps 8000/5173; change `API_PORT`/`WEB_PORT` in local `.env` if occupied | Open (cosmetic) |
| **KI-012** | In-process login rate limiter | Low | Limiter state is per-process and resets on restart; not shared across workers (ADR-0011) | Adequate for single-node MVP; move to Redis (SVC-QUEUE) in a later phase | Open (accepted for MVP) |
| **KI-013** | Sigma SUBSET, not full Sigma | Med | Some real-world Sigma rules use features we don't implement (aggregations, timeframes, field-ref) | Documented subset (ADR-0015); no full-compatibility claim; aggregation-style detections handled via correlation | Open (by design) |
| **KI-014** | Full-text search is token-based | Low | `tsvector` tokenization means substring queries differ from literal match (e.g. "powershell" vs "powershell.exe") | Use field filters for exact values; search matches whole tokens; documented in API_SPECIFICATIONS | Open (accepted) |
| **KI-015** | Synthetic detection metrics are not real-world efficacy | Med | Recall/precision of 1.0 are on labelled synthetic data crafted to match rules | Reported honestly as synthetic-set metrics; real-world tuning needs real telemetry (out of scope) | Open (by design) |
| **KI-016** | PII masking / exposure detectors are heuristic | Med | Regex detectors for PII, secrets and verbose errors can miss novel formats or over-match | Conservative patterns; run only over synthetic fixtures; used to *verify* masking, not as a DLP product | Open (by design) |
| **KI-017** | Web posture score is a heuristic | Low | The L2 posture score is a documented weighted heuristic for the synthetic target, not a universal rating | Formula and weights documented in-code and in API_SPECIFICATIONS; synthetic target only | Open (by design) |
| **KI-018** | WAF effectiveness is measured on synthetic traffic | Med | WAF precision/recall/FPR come from labelled synthetic traffic with modelled CRS-style decisions; ModSecurity/CRS is not run live (ADR-0017) | Reported honestly with a caveat note in the payload and UI; live CRS is an optional future component | Open (by design) |
| **KI-019** | Identity risk score & domain posture are heuristics | Low | The L1 per-account risk and domain posture are documented weighted heuristics over the synthetic domain, not universal ratings | Formula/weights documented in-code and API_SPECIFICATIONS; synthetic domain only | Open (by design) |
| **KI-020** | No live Windows/AD environment | Med | L1 runs on a synthetic AD inventory + prerecorded Windows/Sysmon events; no Windows VM is stood up (ADR-0020) | Deferred/opt-in pending RAM/storage/licensing review + owner approval; detections validated on labelled synthetic events | Open (deferred) |

**Severity:** High = can block a P0 phase; Med = needs a plan; Low = monitor.
