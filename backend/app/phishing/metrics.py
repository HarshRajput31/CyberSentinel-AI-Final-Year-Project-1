"""Classification metrics — reported as actually measured on held-out data.

No target accuracy is assumed or promised anywhere; every number here is computed
from the evaluation split at scan time.
"""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def compute_metrics(y_true: list[int], y_score: list[float], *, threshold: float = 0.5) -> dict[str, Any]:
    """Binary metrics with the phishing class as positive (1)."""
    yt = np.asarray(y_true, dtype=int)
    ys = np.asarray(y_score, dtype=float)
    yp = (ys >= threshold).astype(int)

    # confusion_matrix with fixed labels so a degenerate split still yields 2x2.
    cm = confusion_matrix(yt, yp, labels=[0, 1])
    tn, fp, fn, tp = (int(x) for x in cm.ravel())

    # roc_auc needs both classes present in y_true.
    try:
        roc_auc = float(roc_auc_score(yt, ys)) if len(set(yt.tolist())) > 1 else float("nan")
    except ValueError:
        roc_auc = float("nan")

    return {
        "threshold": threshold,
        "accuracy": float(accuracy_score(yt, yp)),
        "precision": float(precision_score(yt, yp, zero_division=0)),
        "recall": float(recall_score(yt, yp, zero_division=0)),
        "f1": float(f1_score(yt, yp, zero_division=0)),
        "roc_auc": roc_auc,
        "false_positive_rate": fp / (fp + tn) if (fp + tn) else 0.0,
        "false_negative_rate": fn / (fn + tp) if (fn + tp) else 0.0,
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "support": {"negative": int((yt == 0).sum()), "positive": int((yt == 1).sum())},
    }
