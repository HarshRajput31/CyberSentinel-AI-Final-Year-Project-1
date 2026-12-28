"""Load Sigma-subset rule YAML files from disk into the detection_rules table."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import get_logger
from app.db.models.detection import DetectionRule

logger = get_logger("app.siem.loader")

_LEVEL_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "info",
    "info": "info",
}

# Repo-relative rules dir (works in local dev / tests where the backend sits in the repo).
_REPO_RULES_DIR = Path(__file__).resolve().parents[4] / "detection_rules" / "sigma"


def default_rules_dir() -> Path:
    """Configured dir (mounted in the container) if present, else the repo path."""
    configured = Path(settings.siem_rules_dir)
    return configured if configured.is_dir() else _REPO_RULES_DIR


def _parse_tags(tags: list[str]) -> tuple[str | None, str | None]:
    """Extract (tactic, technique) from attack.* tags."""
    tactic: str | None = None
    technique: str | None = None
    for tag in tags or []:
        t = str(tag).lower()
        if t.startswith("attack."):
            val = t.split(".", 1)[1]
            if val.startswith("t") and val[1:].split(".")[0].isdigit():
                technique = val.upper().split(".")[0]
            else:
                tactic = val
    return tactic, technique


def _rule_to_row(doc: dict[str, Any]) -> dict[str, Any]:
    tactic, technique = _parse_tags(doc.get("tags", []))
    fps = doc.get("falsepositives") or doc.get("false_positives") or []
    if isinstance(fps, list):
        fps = "; ".join(str(x) for x in fps)
    return {
        "rule_id": doc["id"],
        "title": doc["title"],
        "description": doc.get("description", ""),
        "source": "sigma-subset",
        "severity": _LEVEL_MAP.get(str(doc.get("level", "medium")).lower(), "medium"),
        "enabled": bool(doc.get("enabled", True)),
        "attack_tactic": tactic,
        "attack_technique": technique,
        "logsource": doc.get("logsource", {}) or {},
        "detection": doc.get("detection", {}) or {},
        "false_positives": fps,
    }


def load_rule_files(rules_dir: Path | None = None) -> list[dict[str, Any]]:
    rules_dir = rules_dir or default_rules_dir()
    rows: list[dict[str, Any]] = []
    if not rules_dir.is_dir():
        logger.warning("rules_dir_missing", extra={"path": str(rules_dir)})
        return rows
    for path in sorted(rules_dir.glob("*.yml")):
        try:
            doc = yaml.safe_load(path.read_text())
            if doc:
                rows.append(_rule_to_row(doc))
        except Exception as exc:  # noqa: BLE001 - skip a bad rule file, keep the rest
            logger.warning("rule_parse_failed", extra={"path": str(path), "error": str(exc)})
    return rows


def sync_rules(db: Session, rules_dir: Path | None = None) -> int:
    """Upsert rule files into the DB by rule_id. Returns number of rules synced."""
    rows = load_rule_files(rules_dir)
    existing = {r.rule_id: r for r in db.scalars(select(DetectionRule)).all()}
    for row in rows:
        current = existing.get(row["rule_id"])
        if current is None:
            db.add(DetectionRule(**row))
        else:
            for k, v in row.items():
                setattr(current, k, v)
    db.flush()
    return len(rows)
