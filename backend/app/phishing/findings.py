"""Construct defensive findings from dataset quality, model performance and
flagged-message exemplars. Findings feed remediation tracking and before/after
comparison, mirroring the other labs.
"""

from __future__ import annotations

from app.phishing.attachments import dangerous_attachments
from app.phishing.dataset import MIN_MINORITY_FRAC, MIN_PER_CLASS, MIN_TOTAL
from app.phishing.headers import auth_summary
from app.phishing.schema import EmailMessage, Finding, FindingType, Label, Prediction, Severity
from app.phishing.urls import analyze_url

# Model-performance targets. A model below a target raises a finding (documented,
# synthetic-data targets — not a real-world efficacy claim).
TARGET_RECALL = 0.90
TARGET_FPR = 0.05
TARGET_ROC_AUC = 0.90


def dataset_findings(quality: dict) -> list[Finding]:
    out: list[Finding] = []
    total = quality["total"]
    if total < MIN_TOTAL or min(quality["phishing"], quality["legit"]) < MIN_PER_CLASS:
        out.append(Finding(
            finding_type=FindingType.dataset_too_small,
            severity=Severity.medium,
            title="Training corpus is small",
            description=f"{total} messages ({quality['phishing']} phishing / {quality['legit']} legit); "
                        "metrics have high variance at this size.",
            target="dataset:size",
            recommendation=f"Grow the corpus to >= {MIN_TOTAL} messages and >= {MIN_PER_CLASS} per class.",
            evidence={k: quality[k] for k in ("total", "phishing", "legit")},
        ))
    if quality["minority_fraction"] < MIN_MINORITY_FRAC and total:
        out.append(Finding(
            finding_type=FindingType.dataset_imbalance,
            severity=Severity.medium,
            title="Class imbalance in the corpus",
            description=f"Minority class is {quality['minority_fraction']:.0%} of the corpus; "
                        "accuracy is misleading and the model may under-detect the minority class.",
            target="dataset:balance",
            recommendation="Rebalance the corpus or use class weighting; report precision/recall, not accuracy.",
            evidence={"minority_fraction": quality["minority_fraction"]},
        ))
    if quality["duplicate_count"] > 0:
        out.append(Finding(
            finding_type=FindingType.duplicate_samples,
            severity=Severity.low,
            title="Duplicate samples in the corpus",
            description=f"{quality['duplicate_count']} duplicate messages; these are removed before "
                        "splitting but indicate a noisy source.",
            target="dataset:duplicates",
            recommendation="De-duplicate the source corpus so train/test counts are accurate.",
            evidence={"duplicate_count": quality["duplicate_count"]},
        ))
    return out


def leakage_findings(train_ids: set[str], test_ids: set[str]) -> list[Finding]:
    overlap = train_ids & test_ids
    if overlap:
        return [Finding(
            finding_type=FindingType.potential_data_leakage,
            severity=Severity.high,
            title="Template appears in both train and test",
            description=f"{len(overlap)} template group(s) straddle the split; metrics would be optimistic.",
            target="dataset:leakage",
            recommendation="Split by template group so no template appears in both splits.",
            evidence={"overlapping_groups": sorted(overlap)[:10]},
        )]
    return []


def performance_findings(best_metrics: dict, *, model_name: str) -> list[Finding]:
    out: list[Finding] = []
    recall = best_metrics.get("recall", 0.0)
    fpr = best_metrics.get("false_positive_rate", 1.0)
    roc = best_metrics.get("roc_auc", 0.0)
    if recall < TARGET_RECALL:
        out.append(Finding(
            finding_type=FindingType.low_recall,
            severity=Severity.high,
            title=f"Recall below target ({recall:.2f} < {TARGET_RECALL:.2f})",
            description="The classifier misses phishing messages (false negatives) at the tuned threshold.",
            target="model:recall",
            recommendation="Add phishing training examples, tune the threshold, or add discriminative features.",
            evidence={"recall": recall, "model": model_name},
        ))
    if fpr > TARGET_FPR:
        out.append(Finding(
            finding_type=FindingType.high_false_positive_rate,
            severity=Severity.medium,
            title=f"False-positive rate above target ({fpr:.2f} > {TARGET_FPR:.2f})",
            description="Legitimate mail is being flagged as phishing; this erodes analyst trust.",
            target="model:fpr",
            recommendation="Raise the threshold or add features that separate benign bulk mail from phishing.",
            evidence={"false_positive_rate": fpr, "model": model_name},
        ))
    if roc == roc and roc < TARGET_ROC_AUC:  # roc==roc filters NaN
        out.append(Finding(
            finding_type=FindingType.low_roc_auc,
            severity=Severity.low,
            title=f"ROC-AUC below target ({roc:.2f} < {TARGET_ROC_AUC:.2f})",
            description="Overall ranking quality is weak; the score is not well separated between classes.",
            target="model:roc_auc",
            recommendation="Improve features or corpus quality to increase class separation.",
            evidence={"roc_auc": roc, "model": model_name},
        ))
    return out


def message_findings(messages: list[EmailMessage], predictions: list[Prediction], *, limit: int = 25) -> list[Finding]:
    """Per-message indicator exemplars for messages the model predicts phishing."""
    pred_by_id = {p.msg_id: p for p in predictions}
    out: list[Finding] = []
    for m in messages:
        p = pred_by_id.get(m.msg_id)
        if p is None or p.label_pred != Label.phishing:
            continue
        out.extend(_indicators_for(m))
        if len(out) >= limit:
            break
    return out[:limit]


def _indicators_for(m: EmailMessage) -> list[Finding]:
    out: list[Finding] = []
    auth = auth_summary(m)
    tgt = f"msg:{m.msg_id}"
    if auth["any_auth_fail"]:
        out.append(Finding(
            finding_type=FindingType.auth_failure, severity=Severity.medium,
            title=f"Authentication failure on '{m.subject[:48]}'",
            description="Message failed SPF/DKIM/DMARC — a common spoofing indicator.",
            target=f"{tgt}:auth", recommendation="Quarantine on DMARC failure; verify sender alignment.",
            evidence={"spf": m.spf.value, "dkim": m.dkim.value, "dmarc": m.dmarc.value, "sender": m.sender},
        ))
    bad_urls = [u for u in m.urls if _url_is_suspicious(u)]
    if bad_urls:
        lookalike = any(analyze_url(u)["lookalike_brand"] for u in bad_urls)
        out.append(Finding(
            finding_type=FindingType.lookalike_domain if lookalike else FindingType.suspicious_url,
            severity=Severity.high if lookalike else Severity.medium,
            title=f"Suspicious link in '{m.subject[:48]}'",
            description="URL shows phishing indicators (lookalike brand, IP host, punycode, shortener or risky TLD).",
            target=f"{tgt}:url", recommendation="Block/rewrite the URL and warn the recipient.",
            evidence={"urls": bad_urls[:5]},
        ))
    dangerous = dangerous_attachments(m)
    if dangerous:
        out.append(Finding(
            finding_type=FindingType.dangerous_attachment, severity=Severity.high,
            title=f"Dangerous attachment in '{m.subject[:48]}'",
            description="Executable, macro-enabled or double-extension attachment.",
            target=f"{tgt}:attachment",
            recommendation="Strip/sandbox the attachment; block executable types at the gateway.",
            evidence={"attachments": dangerous},
        ))
    return out


def _url_is_suspicious(url: str) -> bool:
    a = analyze_url(url)
    return bool(
        a["is_ip"] or a["is_punycode"] or a["has_at"] or a["is_shortener"]
        or a["suspicious_tld"] or a["lookalike_brand"]
    )
