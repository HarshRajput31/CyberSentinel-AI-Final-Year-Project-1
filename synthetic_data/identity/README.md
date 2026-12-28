# Active Directory lab fixtures (L1 / SVC-IDENTITY)

Reproducible, **synthetic** fixtures for the Active Directory Security & Defense lab
(Phase 05). Nothing here describes or targets a real directory.

Two variants of one synthetic domain (`CORP.LOCAL`):

| Variant | Meaning |
|---------|---------|
| `baseline/` | deliberately weak directory: privileged sprawl (12+ Domain Admins), stale & dormant admins, a risky SPN service account, a nested privileged group, weak password policy + GPO (LM hash, NTLMv1, no SMB signing, unconstrained delegation), plus prerecorded attack-indicator events |
| `hardened/` | the same directory after defensive fixes, with a clean event set |

Each variant directory contains:

- `domain.json` — the declared `Domain` (users, groups, password policy, GPO).
- `events.jsonl` — one synthetic/prerecorded `IdentityEvent` per line (Windows Security +
  Sysmon): benign business-hours logons plus, in `baseline`, labelled indicators —
  brute force → lockout, off-hours & workstation admin logons, a user added to Domain
  Admins, security-log clearing, and encoded PowerShell on a DC.

## Synthetic identities (never real)

- The `CORP.LOCAL` test domain; fictional account names (`alice`, `admin1`, `svc_sql`…).
- Internal RFC1918 addresses (`10.0.0.0/8`) and documentation attacker ranges
  (`203.0.113.0/24`, `198.51.100.0/24`).

## Regenerating

Fixtures are produced deterministically (seeded) by `app/identity/synthetic.py`:

```python
from app.identity.synthetic import generate_scan_data
domain, events = generate_scan_data("baseline", scale=0.3, seed=1337)
```

Tests load them via `app/identity/fixtures.py` (`load_fixture_set("baseline")`). The API's
`POST /identity/scan` generates fresh synthetic data at any scale on demand.

## Scope

Defensive only. These fixtures exist to **validate detection and defensive investigation** —
not to attack anything. No Windows VM is run (an isolated Windows/AD VM is optional and
deferred; see `docs/DECISION_LOG.md` ADR-0020). No credential theft, privilege escalation
or lateral movement is implemented.
