"""Dataset ingestion, validation and quality assessment.

Loads a labelled corpus (synthetic by default; optionally a locally-provided,
appropriately-licensed research corpus via the opt-in adapter — see ADR-0022),
validates its shape, and reports quality statistics used both for findings and for
the dataset-quality dashboard panel.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from app.phishing.schema import Dataset, EmailMessage, Label

# Minimum corpus sizes below which measured metrics are not trustworthy.
MIN_TOTAL = 60
MIN_PER_CLASS = 15
# Class balance below this minority fraction is flagged.
MIN_MINORITY_FRAC = 0.30


def validate(messages: list[EmailMessage]) -> list[str]:
    """Return a list of structural problems (empty == valid)."""
    problems: list[str] = []
    ids = [m.msg_id for m in messages]
    if len(set(ids)) != len(ids):
        problems.append("duplicate msg_id values present")
    if any(not m.msg_id for m in messages):
        problems.append("one or more messages have an empty msg_id")
    labels = {m.label for m in messages}
    if not labels <= {Label.phishing, Label.legit}:
        problems.append("unexpected label values present")
    return problems


def assess_quality(dataset: Dataset) -> dict[str, Any]:
    """Class balance, duplicate rate, label coverage, and basic size stats."""
    msgs = dataset.messages
    total = len(msgs)
    by_label = Counter(m.label.value for m in msgs)
    phishing = by_label.get("phishing", 0)
    legit = by_label.get("legit", 0)
    minority = min(phishing, legit)
    minority_frac = (minority / total) if total else 0.0

    sigs = [f"{m.subject}\x00{m.body}".strip().lower() for m in msgs]
    dup_count = len(sigs) - len(set(sigs))

    return {
        "name": dataset.name,
        "variant": dataset.variant,
        "total": total,
        "phishing": phishing,
        "legit": legit,
        "minority_fraction": round(minority_frac, 3),
        "duplicate_count": dup_count,
        "duplicate_rate": round(dup_count / total, 3) if total else 0.0,
        "with_urls": sum(1 for m in msgs if m.urls),
        "with_attachments": sum(1 for m in msgs if m.attachments),
        "structural_problems": validate(msgs),
    }
