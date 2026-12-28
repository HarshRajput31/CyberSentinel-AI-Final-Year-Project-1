"""Load the committed, reproducible web-security fixtures from disk.

A fixture set is a directory containing:
  - ``app_profile.json``       the declared AppProfile
  - ``transactions.jsonl``     one HttpTransaction per line
  - ``masking_cases.jsonl``    one MaskingCase per line

Used by tests (and available to scans) so results are reproducible without the
generator. All fixtures are synthetic.
"""

from __future__ import annotations

import json
from pathlib import Path

from app.core.config import settings
from app.websec.schema import AppProfile, HttpTransaction, MaskingCase


def default_fixtures_dir() -> Path:
    """Resolve the fixtures root (configurable; falls back to the repo path)."""
    configured = getattr(settings, "websec_fixtures_dir", "")
    if configured and Path(configured).exists():
        return Path(configured)
    # backend/app/websec/fixtures.py -> parents[3] == repo/backend ; repo == parents[4]
    return Path(__file__).resolve().parents[4] / "synthetic_data" / "websec"


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def load_fixture_set(
    variant: str = "baseline", *, root: Path | None = None
) -> tuple[AppProfile, list[HttpTransaction], list[MaskingCase]]:
    base = (root or default_fixtures_dir()) / variant
    profile = AppProfile.model_validate_json((base / "app_profile.json").read_text(encoding="utf-8"))
    txns = [HttpTransaction.model_validate(r) for r in _read_jsonl(base / "transactions.jsonl")]
    cases = [MaskingCase.model_validate(r) for r in _read_jsonl(base / "masking_cases.jsonl")]
    return profile, txns, cases
