"""Load the committed, reproducible identity fixtures from disk.

A fixture set is a directory containing:
  - ``domain.json``     the declared synthetic Domain (inventory + policy + GPO)
  - ``events.jsonl``    one IdentityEvent per line (Windows/Sysmon)

Used by tests (and available to scans) so results are reproducible without the
generator. All fixtures are synthetic.
"""

from __future__ import annotations

import json
from pathlib import Path

from app.core.config import settings
from app.identity.schema import Domain, IdentityEvent


def default_fixtures_dir() -> Path:
    configured = getattr(settings, "identity_fixtures_dir", "")
    if configured and Path(configured).exists():
        return Path(configured)
    # backend/app/identity/fixtures.py -> parents[4] == repo root
    return Path(__file__).resolve().parents[4] / "synthetic_data" / "identity"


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
) -> tuple[Domain, list[IdentityEvent]]:
    base = (root or default_fixtures_dir()) / variant
    domain = Domain.model_validate_json((base / "domain.json").read_text(encoding="utf-8"))
    events = [IdentityEvent.model_validate(r) for r in _read_jsonl(base / "events.jsonl")]
    return domain, events
