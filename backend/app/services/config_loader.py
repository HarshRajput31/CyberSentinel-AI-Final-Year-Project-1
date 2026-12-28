"""Load the lab resource-budget and data-retention config files (NFR-001, FR-015).

Both files are optional; sensible defaults are returned if absent or malformed, with
a logged warning, so the API stays up even when a config file is missing.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger("app.config_loader")

_DEFAULT_BUDGET: dict[str, Any] = {
    "active_profile": "core",
    "profiles": {
        "core": {"mem_budget_mb": 12288, "description": "Default: SIEM + API + agents"},
        "detonation": {"mem_budget_mb": 12288, "description": "L5 VM; SIEM scaled down"},
    },
    "labs": {
        "L1": {"max_mem_mb": 512, "enabled": False},
        "L2": {"max_mem_mb": 512, "enabled": False},
        "L3": {"max_mem_mb": 4096, "enabled": False},
        "L4": {"max_mem_mb": 512, "enabled": False},
        "L5": {"max_mem_mb": 4096, "enabled": False, "mutually_exclusive_with": ["siem"]},
    },
}

_DEFAULT_RETENTION: dict[str, Any] = {
    "events": {"retention_days": 7, "rollover_gb": 2},
    "alerts": {"retention_days": 90},
    "audit_logs": {"retention_days": 365},
    "findings": {"retention_days": 180},
    "reports": {"retention_days": 30},
}


def _load_yaml(path: str, default: dict[str, Any], label: str) -> dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        logger.warning("config_missing", extra={"config": label, "path": path})
        return default
    try:
        data = yaml.safe_load(p.read_text()) or {}
        if not isinstance(data, dict):
            raise ValueError("top-level YAML must be a mapping")
        return data
    except Exception as exc:  # noqa: BLE001 - defensive: never crash on bad config
        logger.warning("config_invalid", extra={"config": label, "path": path, "error": str(exc)})
        return default


@lru_cache
def load_resource_budget() -> dict[str, Any]:
    return _load_yaml(settings.resource_budget_path, _DEFAULT_BUDGET, "resource_budget")


@lru_cache
def load_retention() -> dict[str, Any]:
    return _load_yaml(settings.retention_config_path, _DEFAULT_RETENTION, "retention")


def active_mem_budget_mb() -> float:
    budget = load_resource_budget()
    profile = budget.get("active_profile", "core")
    profiles = budget.get("profiles", {})
    prof = profiles.get(profile, {})
    return float(prof.get("mem_budget_mb", 12288))


def active_profile_name() -> str:
    return str(load_resource_budget().get("active_profile", "core"))
