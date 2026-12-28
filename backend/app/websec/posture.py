"""Application security posture scoring.

Transparent, documented weighted score over the lab's own measurements. This is a
heuristic for *this synthetic application*, not a universal security rating.
"""

from __future__ import annotations

from typing import Any

from app.websec.schema import Finding, Severity

# Component weights (sum to 1.0).
WEIGHTS = {
    "headers": 0.20,
    "tls": 0.15,
    "masking": 0.20,
    "waf": 0.15,
    "findings": 0.30,
}

# Penalty applied to the "findings health" component, per open finding.
_PENALTY = {
    Severity.critical: 25,
    Severity.high: 12,
    Severity.medium: 5,
    Severity.low: 2,
    Severity.info: 0,
}


def findings_health(findings: list[Finding]) -> int:
    penalty = sum(_PENALTY[f.severity] for f in findings)
    return max(0, 100 - penalty)


def score(
    *,
    header_score: int,
    tls_score: int,
    masking_pass_rate: float,
    waf_recall_pct: float | None,
    findings: list[Finding],
) -> dict[str, Any]:
    waf_component = waf_recall_pct if waf_recall_pct is not None else 70.0  # neutral if unmeasured
    fh = findings_health(findings)
    components = {
        "headers": float(header_score),
        "tls": float(tls_score),
        "masking": float(masking_pass_rate),
        "waf": float(waf_component),
        "findings": float(fh),
    }
    total = round(sum(components[k] * w for k, w in WEIGHTS.items()))
    return {
        "score": total,
        "grade": _letter(total),
        "components": {k: round(v, 1) for k, v in components.items()},
        "weights": WEIGHTS,
        "findings_health": fh,
        "method": (
            "0.20*headers + 0.15*tls + 0.20*masking + 0.15*waf_recall + 0.30*findings_health; "
            "findings_health = 100 - severity-weighted open-finding penalty. Heuristic, synthetic target."
        ),
    }


def _letter(s: int) -> str:
    if s >= 90:
        return "A"
    if s >= 80:
        return "B"
    if s >= 70:
        return "C"
    if s >= 60:
        return "D"
    return "F"
