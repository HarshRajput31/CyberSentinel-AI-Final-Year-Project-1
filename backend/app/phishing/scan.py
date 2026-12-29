"""Phishing-detection scan orchestrator (L4 / SVC-PHISH).

One scan: load a labelled corpus → assess quality → train the classifier with leakage
controls and compare LR vs RF → classify the corpus with explanations → derive
findings (dataset/model/exemplars) → persist run, message snapshot, findings, model
version → reconcile remediation → (optionally) forward predicted-phishing to the SIEM.

Two variants give a real before/after story:
  * ``baseline`` — imbalanced corpus + under-tuned model (no class weighting, fixed 0.5
    threshold) → weaker measured metrics and dataset findings.
  * ``tuned``    — balanced corpus + class-weighted model + train-tuned threshold.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.db.models.phishing import PhishFinding, PhishMessageRow, PhishScanRun
from app.phishing import dataset as dataset_mod
from app.phishing import findings as findings_mod
from app.phishing import model as model_mod
from app.phishing import posture as posture_mod
from app.phishing import registry, remediation, siem_bridge
from app.phishing.attachments import dangerous_attachments
from app.phishing.model import _dedup, _split_by_group
from app.phishing.schema import Dataset, Finding
from app.phishing.synthetic import generate_corpus

logger = get_logger("app.phishing.scan")


def _train_config(variant: str) -> dict[str, Any]:
    if variant == "baseline":
        return {"tune": False, "class_weight": None}
    return {"tune": True, "class_weight": "balanced"}


def load_dataset(variant: str = "tuned", *, scale: float = 1.0, seed: int = 1337) -> Dataset:
    return generate_corpus(variant, scale=scale, seed=seed)


def analyze(dataset: Dataset, *, variant: str) -> tuple[model_mod.TrainedModel, list[Finding], dict[str, Any]]:
    quality = dataset_mod.assess_quality(dataset)
    model = model_mod.train(dataset, **_train_config(variant))

    deduped, _ = _dedup(dataset.messages)
    train_msgs, test_msgs = _split_by_group(deduped)
    train_ids = {m.template_id or m.msg_id for m in train_msgs}
    test_ids = {m.template_id or m.msg_id for m in test_msgs}

    lr_metrics = model.leaderboard["logistic_regression"]
    predictions = model.predict(deduped)

    # Lab findings drive posture + remediation + before/after. They are the lab's
    # *defensive gaps* (dataset quality, leakage, model performance) — NOT the
    # per-message phishing detections, which are successful outputs surfaced via the
    # messages API and would otherwise penalise the lab for detecting phishing.
    findings: list[Finding] = []
    findings += findings_mod.dataset_findings(quality)
    findings += findings_mod.leakage_findings(train_ids, test_ids)
    findings += findings_mod.performance_findings(lr_metrics, model_name="logistic_regression")

    posture = posture_mod.phishing_posture(best_metrics=lr_metrics, quality=quality, findings=findings)
    rf_f1 = model.leaderboard["random_forest"]["f1"]
    best_model = "logistic_regression" if lr_metrics["f1"] >= rf_f1 else "random_forest"

    metrics = {
        "dataset_quality": quality,
        "leaderboard": model.leaderboard,
        "classifier_of_record": "logistic_regression",
        "best_by_f1": best_model,
        "threshold": model.threshold,
        "posture": posture,
        "timings": model.timings,
    }
    return model, findings, {"metrics": metrics, "predictions": predictions, "deduped": deduped,
                             "test_ids_msg": {m.msg_id for m in test_msgs}}


def run_scan(
    db: Session, *, variant: str = "tuned", scale: float = 1.0, seed: int = 1337,
    label: str | None = None, forward_siem: bool = True,
) -> dict[str, Any]:
    ds = load_dataset(variant, scale=scale, seed=seed)
    return scan(db, ds, variant=variant, label=label or variant, forward_siem=forward_siem)


def scan(
    db: Session, dataset: Dataset, *, variant: str, label: str = "scan", forward_siem: bool = True
) -> dict[str, Any]:
    model, findings, extra = analyze(dataset, variant=variant)
    metrics = extra["metrics"]
    predictions = extra["predictions"]
    deduped = extra["deduped"]
    test_ids_msg: set[str] = extra["test_ids_msg"]
    posture = metrics["posture"]
    by_sev = Counter(f.severity.value for f in findings)

    run = PhishScanRun(
        label=label,
        dataset_name=dataset.name,
        message_count=model.dataset_quality["after_dedup"],
        train_count=model.dataset_quality["train_count"],
        test_count=model.dataset_quality["test_count"],
        finding_count=len(findings),
        findings_by_severity=dict(by_sev),
        best_model=metrics["best_by_f1"],
        posture_score=posture["score"],
        posture_grade=posture["grade"],
        metrics=metrics,
    )
    db.add(run)
    db.flush()

    pred_by_id = {p.msg_id: p for p in predictions}
    db.add_all(
        PhishMessageRow(
            scan_run_id=run.id,
            msg_id=m.msg_id,
            label_true=m.label.value,
            label_pred=pred_by_id[m.msg_id].label_pred.value,
            score=pred_by_id[m.msg_id].score,
            subject=m.subject[:512],
            sender=m.sender[:320],
            sender_domain=m.sender_domain[:255],
            spf=m.spf.value, dkim=m.dkim.value, dmarc=m.dmarc.value,
            url_count=len(m.urls),
            has_dangerous_attachment=bool(dangerous_attachments(m)),
            in_test=m.msg_id in test_ids_msg,
            top_features=[fc.model_dump() for fc in pred_by_id[m.msg_id].top_features],
        )
        for m in deduped
        if m.msg_id in pred_by_id
    )
    db.add_all(
        PhishFinding(
            scan_run_id=run.id,
            finding_type=f.finding_type.value,
            severity=f.severity.value,
            title=f.title,
            description=f.description,
            target=f.target[:512],
            recommendation=f.recommendation,
            attack_tactic=f.attack_tactic,
            attack_technique=f.attack_technique,
            evidence=f.evidence,
            finding_key=f.key()[:600],
        )
        for f in findings
    )

    remediation_stats = remediation.reconcile(db, run.id, findings)
    registry.register(db, scan_run_id=run.id, model=model, dataset=dataset, version_label=label)
    run.finished_at = datetime.now(UTC)
    db.flush()

    lr = metrics["leaderboard"]["logistic_regression"]
    summary: dict[str, Any] = {
        "scan_run_id": str(run.id),
        "label": label,
        "dataset": dataset.name,
        "messages": run.message_count,
        "train_count": run.train_count,
        "test_count": run.test_count,
        "findings": len(findings),
        "findings_by_severity": dict(by_sev),
        "posture_score": posture["score"],
        "posture_grade": posture["grade"],
        "best_model": metrics["best_by_f1"],
        "metrics": {k: lr[k] for k in ("accuracy", "precision", "recall", "f1", "roc_auc",
                                       "false_positive_rate", "false_negative_rate")},
        "remediation": remediation_stats,
    }
    if forward_siem:
        siem_summary = siem_bridge.forward_to_siem(db, deduped, predictions)
        summary["siem"] = siem_summary.get("totals")
        summary["siem_detection"] = siem_summary.get("detection")
    logger.info("phishing_scan_complete", extra={"label": label, "findings": len(findings)})
    return summary
