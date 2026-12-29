"""Load the committed, reproducible phishing corpus from disk.

A fixture set is a directory containing:
  - ``dataset.json``   dataset metadata (name, variant)
  - ``messages.jsonl`` one EmailMessage per line

Opt-in external adapter (ADR-0022): if ``settings.phishing_external_dataset_dir`` is
set and contains a ``messages.jsonl``, it is loaded instead. This lets an operator
drop in an appropriately-licensed research corpus locally; such corpora are never
auto-downloaded and never committed. All default fixtures are synthetic.
"""

from __future__ import annotations

import json
from pathlib import Path

from app.core.config import settings
from app.phishing.schema import Dataset, EmailMessage


def default_fixtures_dir() -> Path:
    configured = getattr(settings, "phishing_fixtures_dir", "")
    if configured and Path(configured).exists():
        return Path(configured)
    # backend/app/phishing/fixtures.py -> parents[3] == repo root (CyberSentinel-AI)
    return Path(__file__).resolve().parents[3] / "synthetic_data" / "phishing"


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def _load_dir(base: Path, *, name: str, variant: str) -> Dataset:
    meta_path = base / "dataset.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    messages = [EmailMessage.model_validate(r) for r in _read_jsonl(base / "messages.jsonl")]
    return Dataset(name=meta.get("name", name), variant=meta.get("variant", variant), messages=messages)


def external_dataset() -> Dataset | None:
    """Load the opt-in, locally-provided external corpus if configured and present."""
    ext = getattr(settings, "phishing_external_dataset_dir", "")
    if ext and (Path(ext) / "messages.jsonl").exists():
        return _load_dir(Path(ext), name="external", variant="external")
    return None


def load_fixture_set(variant: str = "tuned", *, root: Path | None = None) -> Dataset:
    base = (root or default_fixtures_dir()) / variant
    return _load_dir(base, name=f"synthetic-phish-{variant}", variant=variant)
