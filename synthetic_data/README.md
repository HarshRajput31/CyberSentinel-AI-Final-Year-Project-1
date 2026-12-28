# synthetic_data

**Synthetic, defensive-only lab data.** Nothing here is real: no real users, hosts,
IPs, domains, credentials or PII. See `docs/SECURITY_POLICY.md`.

## Contents

- `fixtures/` — small **prerecorded** sample logs, one file per source
  (`*.jsonl` for structured sources, `*.log` for text sources: `nginx`, `linux_auth`).
  Useful as parser fixtures and documentation of each source's raw shape.

## Generator (the bulk of the data)

The programmatic generator lives in the backend so it is importable by the API, tests
and seeding (ADR-0016):

- `backend/app/siem/synthetic.py` — `generate(scale, seed)` returns a reproducible
  bundle of raw records across all 10 sources (Windows, Sysmon, Linux auth, nginx, WAF,
  DNS, firewall, cloud audit, email, appsec). `scale≈1.0` yields ~11k events.
- Malicious records carry a ground-truth marker (`raw["_gt"] = <rule_id>`) so detection
  accuracy (recall / precision / false-positive rate) can be measured. These markers are
  for evaluation only and are ignored by detection rules.

## How to load data into the SIEM

```bash
# As an admin, via the API (synthetic data only; runs ingest -> detect -> correlate):
curl -X POST http://127.0.0.1:8000/api/v1/siem/generate \
  -H "Authorization: Bearer <admin-token>" -H "Content-Type: application/json" \
  -d '{"scale": 1.0, "seed": 1337}'
```

Detection rules evaluated against this data live in `detection_rules/sigma/`
(Sigma **subset** — full Sigma compatibility is not claimed; see `docs/KNOWN_ISSUES.md`).
