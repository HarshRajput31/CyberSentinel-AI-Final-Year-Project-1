"""Phishing-lab security posture (documented heuristic over measured results).

Posture is a transparency aid, not a benchmark: it combines the measured detection
quality of the classifier-of-record with dataset quality and open-finding health.
All inputs are measured on synthetic, held-out data.
"""

from __future__ import annotations

from typing import Any

from app.phishing.dataset import MIN_MINORITY_FRAC, MIN_TOTAL
from app.phishing.schema import Finding, Severity

_SEV_WEIGHT = {
    Severity.critical: 25,
    Severity.high: 12,
    Severity.medium: 5,
    Severity.low: 2,
    Severity.info: 0,
}

POSTURE_WEIGHTS = {
    "detection_quality": 0.35,
    "false_positive_control": 0.20,
    "dataset_quality": 0.20,
    "findings_health": 0.25,
}


def _detection_quality(best_metrics: dict[str, Any]) -> float:
    f1 = best_metrics.get("f1", 0.0)
    roc = best_metrics.get("roc_auc", 0.0)
    roc = roc if roc == roc else f1  # NaN -> fall back to F1
    return round(100.0 * (0.6 * f1 + 0.4 * roc), 1)


def _dataset_quality(quality: dict[str, Any]) -> float:
    score = 100.0
    if quality["total"] < MIN_TOTAL:
        score -= 30.0
    if quality["minority_fraction"] < MIN_MINORITY_FRAC:
        score -= 30.0
    if quality["duplicate_rate"] > 0:
        score -= min(20.0, quality["duplicate_rate"] * 100.0)
    if quality["structural_problems"]:
        score -= 20.0
    return round(max(0.0, score), 1)


def phishing_posture(
    *, best_metrics: dict[str, Any], quality: dict[str, Any], findings: list[Finding]
) -> dict[str, Any]:
    penalty = sum(_SEV_WEIGHT[f.severity] for f in findings)
    components = {
        "detection_quality": _detection_quality(best_metrics),
        "false_positive_control": round(100.0 * (1.0 - best_metrics.get("false_positive_rate", 1.0)), 1),
        "dataset_quality": _dataset_quality(quality),
        "findings_health": float(max(0, 100 - penalty)),
    }
    total = round(sum(components[k] * w for k, w in POSTURE_WEIGHTS.items()))
    return {
        "score": total,
        "grade": _grade(total),
        "components": components,
        "weights": POSTURE_WEIGHTS,
        "method": (
            "0.35*detection_quality + 0.20*false_positive_control + 0.20*dataset_quality "
            "+ 0.25*findings_health; detection_quality = 0.6*F1 + 0.4*ROC-AUC. "
            "Heuristic over measured synthetic results — not a real-world efficacy claim."
        ),
    }


def _grade(s: int) -> str:
    if s >= 90:
        return "A"
    if s >= 80:
        return "B"
    if s >= 70:
        return "C"
    if s >= 60:
        return "D"
    return "F"
