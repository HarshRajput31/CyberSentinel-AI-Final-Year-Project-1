"""WAF decision classification and false-positive analysis.

Classifies synthetic WAF decisions (allow / log / block) over transactions and,
using the ground-truth labels on the synthetic traffic, measures WAF effectiveness
(precision / recall) and surfaces likely false positives as findings.

The WAF decisions are synthetic (CRS-style rule ids modelled in fixtures). Running a
real ModSecurity + OWASP CRS instance is an optional, deferred local component
(see docs/DECISION_LOG.md ADR-0017).
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from app.websec.schema import Finding, FindingType, HttpTransaction, Severity

_BLOCK = {"block", "deny"}


def classify(txns: list[HttpTransaction]) -> dict[str, Any]:
    """Summarize WAF decisions and effectiveness on labelled synthetic traffic."""
    decided = [t for t in txns if t.waf_decision]
    by_decision: Counter[str] = Counter(t.waf_decision or "none" for t in decided)
    by_attack_type: Counter[str] = Counter(
        (t.attack_type or "unknown") for t in decided if (t.waf_decision in _BLOCK)
    )
    by_rule: Counter[str] = Counter(t.waf_rule or "unknown" for t in decided if t.waf_decision in _BLOCK)

    tp = fp = fn = tn = 0
    for t in decided:
        blocked = t.waf_decision in _BLOCK
        if t.is_attack and blocked:
            tp += 1
        elif t.is_attack and not blocked:
            fn += 1
        elif not t.is_attack and blocked:
            fp += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    fp_rate = fp / (fp + tn) if (fp + tn) else None

    total = len(decided)
    blocks = sum(by_decision[d] for d in _BLOCK if d in by_decision)
    return {
        "total_decisions": total,
        "by_decision": dict(by_decision),
        "block_rate_pct": round(100 * blocks / total, 2) if total else 0.0,
        "blocks_by_attack_type": dict(by_attack_type),
        "blocks_by_rule": dict(by_rule),
        "effectiveness": {
            "true_positive": tp,
            "false_positive": fp,
            "false_negative": fn,
            "true_negative": tn,
            "precision": round(precision, 3) if precision is not None else None,
            "recall": round(recall, 3) if recall is not None else None,
            "false_positive_rate": round(fp_rate, 3) if fp_rate is not None else None,
        },
        "note": "Effectiveness is measured on labelled synthetic traffic only; not a real-world efficacy claim.",
    }


def false_positive_findings(txns: list[HttpTransaction]) -> list[Finding]:
    """A WAF block on benign (non-attack) traffic is a candidate false positive."""
    groups: dict[tuple[str, str], list[str]] = defaultdict(list)
    for t in txns:
        if t.waf_decision in _BLOCK and not t.is_attack:
            groups[(t.waf_rule or "unknown", t.endpoint_template())].append(t.path)
    findings: list[Finding] = []
    for (rule, endpoint), paths in sorted(groups.items()):
        findings.append(
            Finding(
                finding_type=FindingType.waf_false_positive,
                severity=Severity.low,
                title=f"Candidate WAF false positive: rule {rule} on {endpoint}",
                description=f"WAF rule {rule} blocked {len(paths)} benign request(s) to {endpoint}.",
                target=f"waf_fp:{rule}:{endpoint}",
                url=endpoint,
                recommendation="Review and tune the rule (allow-list the legitimate pattern) to cut false positives.",
                evidence={"rule": rule, "endpoint": endpoint, "count": len(paths), "samples": paths[:3]},
            )
        )
    return findings
