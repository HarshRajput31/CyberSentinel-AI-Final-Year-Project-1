"""Twin ↔ lab integration: the canonical shared Cast the labs consume.

``twin_cast()`` returns the digital twin's canonical identities/hosts/domain so a
lab's synthetic generator can bind its telemetry to the shared enterprise instead of
its own ad-hoc defaults. This is how the five laboratories are connected through the
twin at the data-generation layer (in addition to scenario-driven cross-lab events).
"""

from __future__ import annotations

from functools import lru_cache

from app.twin.catalog import build_enterprise, cast_from
from app.twin.schema import Cast


@lru_cache(maxsize=1)
def twin_cast(limit: int = 40) -> Cast:
    return cast_from(build_enterprise(), limit=limit)
