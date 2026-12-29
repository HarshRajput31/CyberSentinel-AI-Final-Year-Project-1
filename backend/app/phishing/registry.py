"""Model version management and performance monitoring.

Each scan registers the trained classifier-of-record (Logistic Regression) as a new
version row with its measured metrics, and persists the model blob (joblib) under a
git-ignored directory so it is regenerable but never committed. Performance monitoring
compares the two most recent versions to surface metric drift.
"""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path
from typing import Any

import joblib
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import get_logger
from app.db.models.phishing import PhishModelVersion
from app.phishing.model import TrainedModel
from app.phishing.schema import Dataset

logger = get_logger("app.phishing.registry")


def dataset_hash(dataset: Dataset) -> str:
    h = hashlib.sha256()
    for m in sorted(dataset.messages, key=lambda x: x.msg_id):
        h.update(f"{m.msg_id}:{m.label.value}".encode())
    return h.hexdigest()[:16]


def _persist_blob(model: TrainedModel, version_id: uuid.UUID) -> str:
    model_dir = getattr(settings, "phishing_model_dir", "") or "/tmp/phishing_models"
    path = Path(model_dir)
    try:
        path.mkdir(parents=True, exist_ok=True)
        blob = path / f"{version_id}.joblib"
        joblib.dump(model, blob)
        return str(blob)
    except OSError as exc:  # non-fatal: the DB row is the system of record
        logger.warning("phish_model_persist_failed", extra={"error": str(exc)})
        return ""


def register(
    db: Session, *, scan_run_id: uuid.UUID, model: TrainedModel, dataset: Dataset, version_label: str
) -> PhishModelVersion:
    lr = model.leaderboard["logistic_regression"]
    version_id = uuid.uuid4()
    blob_path = _persist_blob(model, version_id)
    roc = lr.get("roc_auc")
    row = PhishModelVersion(
        id=version_id,
        scan_run_id=scan_run_id,
        version_label=version_label,
        algorithm=model.algorithm,
        params={"threshold": model.threshold, "columns": len(model.columns)},
        dataset_hash=dataset_hash(dataset),
        accuracy=lr.get("accuracy", 0.0),
        precision=lr.get("precision", 0.0),
        recall=lr.get("recall", 0.0),
        f1=lr.get("f1", 0.0),
        roc_auc=None if roc is None or roc != roc else roc,
        false_positive_rate=lr.get("false_positive_rate", 0.0),
        false_negative_rate=lr.get("false_negative_rate", 0.0),
        train_seconds=lr.get("train_seconds", 0.0),
        infer_ms_per_msg=lr.get("infer_ms_per_msg", 0.0),
        model_path=blob_path,
        metrics=model.leaderboard,
    )
    db.add(row)
    db.flush()
    return row


def list_versions(db: Session, *, limit: int = 50) -> list[PhishModelVersion]:
    return list(
        db.execute(
            select(PhishModelVersion).order_by(PhishModelVersion.created_at.desc()).limit(limit)
        ).scalars().all()
    )


def performance_monitoring(db: Session) -> dict[str, Any]:
    versions = list_versions(db, limit=2)
    if len(versions) < 2:
        return {"has_baseline": False, "versions_tracked": len(versions)}
    latest, prev = versions[0], versions[1]

    def d(a: float | None, b: float | None) -> float | None:
        if a is None or b is None:
            return None
        return round(a - b, 4)

    return {
        "has_baseline": True,
        "latest": latest.version_label,
        "previous": prev.version_label,
        "delta": {
            "f1": d(latest.f1, prev.f1),
            "recall": d(latest.recall, prev.recall),
            "precision": d(latest.precision, prev.precision),
            "false_positive_rate": d(latest.false_positive_rate, prev.false_positive_rate),
            "roc_auc": d(latest.roc_auc, prev.roc_auc),
        },
        "regressed": bool(latest.f1 < prev.f1 - 0.02),
    }
