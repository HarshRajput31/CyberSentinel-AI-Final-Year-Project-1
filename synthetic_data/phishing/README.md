# Synthetic phishing corpora (L4 / SVC-PHISH)

Reproducible, **fully synthetic** labelled email corpora for the phishing-detection
lab. Generated deterministically by `backend/app/phishing/synthetic.py`
(`generate_corpus`, seed `1337`, scale `1.0`). No real email, sender, recipient or
PII appears here; brands (`corpbank`, `paypol`, `office365`, …) are invented and all
IPs are in RFC-5737 documentation ranges.

## Layout

```
baseline/   # class-imbalanced (legit-heavy) + a few injected exact duplicates
tuned/      # balanced (~50/50), clean
  dataset.json    # {name, variant, count}
  messages.jsonl  # one EmailMessage per line (ground-truth `label` is for eval only)
```

Each message carries a `template_id` (its scenario group). The train/test split is by
template group, so no scenario straddles the split — the anti-leakage control. A few
"stealth" scenarios (BEC / gift-card) pass SPF/DKIM/DMARC and carry no URL, so only
language cues betray them; these are the hard cases the imbalanced/un-tuned baseline
tends to miss.

## Regenerating

```
cd backend && PYTHONPATH=. .venv/bin/python - <<'PY'
import json, pathlib
from app.phishing.synthetic import generate_corpus
root = pathlib.Path("../synthetic_data/phishing")
for v in ("baseline", "tuned"):
    ds = generate_corpus(v)
    d = root / v; d.mkdir(parents=True, exist_ok=True)
    (d/"dataset.json").write_text(json.dumps({"name": ds.name, "variant": ds.variant, "count": len(ds.messages)}, indent=2)+"\n")
    with (d/"messages.jsonl").open("w") as f:
        for m in ds.messages:
            f.write(json.dumps(m.model_dump(mode="json", exclude={"attachments": {"__all__": {"extension","double_extension"}}}))+"\n")
PY
```

## Opt-in external corpus (ADR-0022)

To evaluate against an appropriately-licensed research corpus (e.g. SpamAssassin, the
Nazario phishing corpus), place a `messages.jsonl` (same `EmailMessage` shape) in a
local directory and set `PHISHING_EXTERNAL_DATASET_DIR` to it. Such corpora are
**never auto-downloaded and never committed**; licensing review is the operator's
responsibility. The synthetic corpora remain the default.
