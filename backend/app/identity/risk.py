"""Identity risk scoring (per-account) and domain security posture (heuristics)."""

from __future__ import annotations

from typing import Any

from app.identity.schema import Domain, Finding, Severity

_SEV_WEIGHT = {
    Severity.critical: 25,
    Severity.high: 12,
    Severity.medium: 5,
    Severity.low: 2,
    Severity.info: 0,
}

# Weights for the domain posture components (sum to 1.0).
POSTURE_WEIGHTS = {
    "password_policy": 0.20,
    "gpo": 0.20,
    "privileged_hygiene": 0.25,
    "findings_health": 0.35,
}

_PRIV_FINDING_PREFIXES = ("privileged_sprawl", "stale_privileged_account", "nested_privileged_group",
                          "service_account_risk")


def _account_of(finding: Finding) -> str | None:
    # targets shaped like "user:<sam>:..."
    if finding.target.startswith("user:"):
        return finding.target.split(":", 2)[1]
    return None


def account_risk(domain: Domain, findings: list[Finding]) -> list[dict[str, Any]]:
    by_user: dict[str, int] = {}
    factors: dict[str, list[str]] = {}
    for f in findings:
        sam = _account_of(f)
        if sam is None:
            continue
        by_user[sam] = by_user.get(sam, 0) + _SEV_WEIGHT[f.severity]
        factors.setdefault(sam, []).append(f.finding_type.value)

    rows: list[dict[str, Any]] = []
    for u in domain.users:
        score = by_user.get(u.sam, 0)
        fac = list(factors.get(u.sam, []))
        if u.is_privileged():
            score += 15
            fac.append("privileged")
        if u.pwd_never_expires:
            score += 10
            fac.append("pwd_never_expires")
        if u.last_logon is None:
            score += 5
            fac.append("never_logged_on")
        score = min(100, score)
        if score <= 0:
            continue
        rows.append({
            "account": u.sam,
            "privileged": u.is_privileged(),
            "risk_score": score,
            "band": _band(score),
            "factors": sorted(set(fac)),
        })
    rows.sort(key=lambda r: -r["risk_score"])
    return rows


def _band(score: int) -> str:
    if score >= 60:
        return "critical"
    if score >= 35:
        return "high"
    if score >= 15:
        return "medium"
    return "low"


def _health(findings: list[Finding], predicate=lambda f: True) -> int:
    penalty = sum(_SEV_WEIGHT[f.severity] for f in findings if predicate(f))
    return max(0, 100 - penalty)


def domain_posture(
    *, password_policy_score: int, gpo_score: int, findings: list[Finding]
) -> dict[str, Any]:
    privileged_hygiene = _health(
        findings, lambda f: f.finding_type.value in _PRIV_FINDING_PREFIXES
    )
    findings_health = _health(findings)
    components = {
        "password_policy": float(password_policy_score),
        "gpo": float(gpo_score),
        "privileged_hygiene": float(privileged_hygiene),
        "findings_health": float(findings_health),
    }
    total = round(sum(components[k] * w for k, w in POSTURE_WEIGHTS.items()))
    return {
        "score": total,
        "grade": _grade(total),
        "components": {k: round(v, 1) for k, v in components.items()},
        "weights": POSTURE_WEIGHTS,
        "method": (
            "0.20*password_policy + 0.20*gpo + 0.25*privileged_hygiene + 0.35*findings_health; "
            "each component 0-100, findings penalties severity-weighted. Heuristic, synthetic domain."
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
