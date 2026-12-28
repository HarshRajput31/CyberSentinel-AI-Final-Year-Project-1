"""Small helpers for SIEM aggregations."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any


def row_dict(rows: Iterable[Any]) -> dict[Any, int]:
    """Turn (key, count) result rows into a plain dict (typed for mypy)."""
    return {r[0]: r[1] for r in rows}
