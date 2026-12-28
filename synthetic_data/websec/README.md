# Web-security lab fixtures (L2 / SVC-WEBSEC)

Reproducible, **synthetic** fixtures for the Web Application Security & WAF Defense lab
(Phase 04). Nothing here describes or targets a real system.

Two variants of one synthetic application (`synthetic-shop`):

| Variant | Meaning |
|---------|---------|
| `baseline/` | deliberately weak config: missing security headers, deprecated TLS, insecure session cookie, sensitive endpoints without auth, masking disabled, PII/secret exposure, an untuned WAF |
| `remediated/` | the same application after defensive fixes |

Each variant directory contains:

- `app_profile.json` — the declared `AppProfile` (endpoints, response headers, TLS,
  cookies, masking policy).
- `transactions.jsonl` — one synthetic `HttpTransaction` per line (request/response,
  WAF decision, ground-truth attack label).
- `masking_cases.jsonl` — predefined PII masking test cases (synthetic identities).

## Synthetic identities (never real)

- Emails use `*.example.test`; hosts are non-routable `*.local.test`.
- SSNs use the reserved `900-xx-xxxx` range; the card number is the well-known
  `4111 1111 1111 1111` test value.
- Attacker IPs use documentation ranges (`203.0.113.0/24`, `198.51.100.0/24`).

## Regenerating

Fixtures are produced deterministically (seeded) by `app/websec/synthetic.py`:

```python
from app.websec.synthetic import generate_scan_data
profile, txns, cases = generate_scan_data("baseline", scale=0.3, seed=1337)
```

Tests load them via `app/websec/fixtures.py` (`load_fixture_set("baseline")`), so results
are reproducible without the generator. The committed set uses `scale=0.3`; the API's
`POST /websec/scan` generates fresh synthetic data at any scale on demand.

## Scope

Defensive only. These fixtures exist to **verify** detection, masking and remediation —
not to attack anything. ModSecurity / OWASP CRS are not run live; WAF decisions are
modelled in the fixtures (see `docs/DECISION_LOG.md` ADR-0017).
