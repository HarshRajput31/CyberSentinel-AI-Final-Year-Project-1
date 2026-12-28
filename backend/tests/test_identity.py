"""Tests for the Active Directory Security & Defense lab (SVC-IDENTITY, Phase 05).

All data is synthetic. No real directory is contacted; no offensive technique is run.
"""

from __future__ import annotations

import uuid

from app.db.models.user import Role
from app.identity import auth_analysis, inventory, policy_review, risk
from app.identity.fixtures import load_fixture_set
from app.identity.scan import analyze, run_scan
from app.identity.synthetic import build_domain, generate_scan_data

# --------------------------------------------------------------------------- unit


def test_inventory_flags_privileged_hygiene_baseline():
    domain = build_domain("baseline")
    findings = inventory.audit(domain)
    types = {f.finding_type.value for f in findings}
    assert "privileged_sprawl" in types
    assert "stale_privileged_account" in types
    assert "dormant_account" in types
    assert "service_account_risk" in types
    assert "nested_privileged_group" in types


def test_inventory_clean_hardened():
    domain = build_domain("hardened")
    findings = inventory.audit(domain)
    # Hardened: minimal admins, no stale/dormant/nested/service risk.
    assert findings == [], [f.title for f in findings]


def test_password_policy_and_gpo_review():
    domain = build_domain("baseline")
    pwd = policy_review.review_password_policy(domain.password_policy)
    assert any("Minimum password length" in f.title for f in pwd)
    assert any(f.finding_type.value == "reversible_encryption" for f in pwd)
    gpo = policy_review.review_gpo(domain.gpo)
    gpo_targets = {f.target for f in gpo}
    assert "gpo:store_lm_hash" in gpo_targets
    assert "gpo:ntlmv1" in gpo_targets
    assert "gpo:unconstrained_delegation" in gpo_targets

    hardened = build_domain("hardened")
    assert policy_review.review(hardened) == []


def test_auth_analysis_detects_attacks():
    domain, events = generate_scan_data("baseline", scale=0.5)
    findings = auth_analysis.analyze(domain, events)
    types = {f.finding_type.value for f in findings}
    assert "account_lockout" in types
    assert "unusual_login" in types
    assert "privilege_change" in types
    assert "audit_log_cleared" in types
    assert "suspicious_process" in types
    # Kerberos/NTLM analysis
    assert "ntlm_usage" in types
    assert "weak_kerberos_encryption" in types


def test_auth_summary_counts():
    domain, events = generate_scan_data("baseline", scale=0.5)
    s = auth_analysis.summarize(events)
    assert s["total_events"] == len(events)
    assert s["lockouts"] >= 1
    assert s["logon_failure"] >= 10  # brute force


def test_privilege_change_added_to_domain_admins():
    domain, events = generate_scan_data("baseline", scale=0.3)
    findings = auth_analysis.analyze(domain, events)
    assert any("added to privileged group 'Domain Admins'" in f.title for f in findings)


def test_risk_scoring_ranks_privileged_and_posture_monotonic():
    db_base = build_domain("baseline")
    fb = inventory.audit(db_base) + policy_review.review(db_base)
    rows = risk.account_risk(db_base, fb)
    assert rows and rows[0]["risk_score"] > 0
    # the risky service account should score (has findings + privileged)
    assert any(r["account"] == "svc_sql" for r in rows)

    _, mb = analyze(*generate_scan_data("baseline", scale=0.3))
    _, mh = analyze(*generate_scan_data("hardened", scale=0.3))
    assert mh["posture"]["score"] > mb["posture"]["score"]
    assert mh["posture"]["grade"] == "A"


def test_fixtures_load_and_analyze():
    for variant in ("baseline", "hardened"):
        domain, events = load_fixture_set(variant)
        assert domain.name == "CORP.LOCAL"
        findings, metrics = analyze(domain, events)
        assert "posture" in metrics
        if variant == "hardened":
            assert metrics["posture"]["grade"] == "A"


# --------------------------------------------------------------------- integration


def test_scan_persists_and_tracks_remediation(db):
    base = run_scan(db, variant="baseline", scale=0.3, forward_siem=False)
    db.commit()
    assert base["findings"] > 0
    assert base["posture_grade"] == "F"
    assert base["remediation"]["opened"] == base["findings"]
    assert base["privileged_users"] > 10  # sprawl

    hard = run_scan(db, variant="hardened", scale=0.3, forward_siem=False)
    db.commit()
    assert hard["posture_score"] > base["posture_score"]
    assert hard["remediation"]["resolved"] > 0
    assert hard["privileged_users"] <= 5


def test_before_after_and_regression(db):
    from app.identity import remediation

    base = run_scan(db, variant="baseline", scale=0.3, forward_siem=False)
    hard = run_scan(db, variant="hardened", scale=0.3, forward_siem=False)
    db.commit()
    ba = remediation.before_after(db, uuid.UUID(base["scan_run_id"]), uuid.UUID(hard["scan_run_id"]))
    assert ba["score_delta"] > 0
    assert ba["resolved_count"] > 0
    reg = remediation.regression_check(db, uuid.UUID(base["scan_run_id"]), uuid.UUID(hard["scan_run_id"]))
    assert reg["passed"] is True


def test_scan_integrates_with_siem(db):
    from sqlalchemy import func, select

    from app.db.models.event import Event

    run_scan(db, variant="baseline", scale=0.3, forward_siem=True)
    db.commit()
    assert (db.scalar(select(func.count()).select_from(Event)) or 0) > 0


# --------------------------------------------------------------------------- API


def test_api_scan_requires_analyst(client, token_factory):
    viewer = token_factory("v_id", "pw-viewer-123", Role.viewer)
    res = client.post("/api/v1/identity/scan", headers={"Authorization": f"Bearer {viewer}"},
                      json={"variant": "baseline", "scale": 0.3, "forward_siem": False})
    assert res.status_code == 403


def test_api_scan_and_read_flow(client, token_factory):
    analyst = token_factory("a_id", "pw-analyst-123", Role.analyst)
    h = {"Authorization": f"Bearer {analyst}"}
    res = client.post("/api/v1/identity/scan", headers=h,
                      json={"variant": "baseline", "scale": 0.3, "forward_siem": False})
    assert res.status_code == 200, res.text
    scan_id = res.json()["scan_run_id"]

    assert client.get("/api/v1/identity/runs", headers=h).json()["total"] >= 1
    assert client.get("/api/v1/identity/dashboard", headers=h).json()["has_data"] is True

    users = client.get(f"/api/v1/identity/runs/{scan_id}/users", headers=h, params={"privileged_only": True})
    assert users.status_code == 200 and len(users.json()) > 5

    findings = client.get(f"/api/v1/identity/runs/{scan_id}/findings", headers=h)
    assert findings.status_code == 200 and len(findings.json()) > 0
    assert findings.json()[0]["severity"] in ("critical", "high")

    tl = client.get(f"/api/v1/identity/runs/{scan_id}/timeline", headers=h, params={"entity": "eviluser"})
    assert tl.status_code == 200 and len(tl.json()["timeline"]) > 0


def test_api_compare_and_remediation_update(client, token_factory):
    analyst = token_factory("a_id2", "pw-analyst-123", Role.analyst)
    h = {"Authorization": f"Bearer {analyst}"}
    b = client.post("/api/v1/identity/scan", headers=h,
                    json={"variant": "baseline", "scale": 0.3, "forward_siem": False}).json()
    r = client.post("/api/v1/identity/scan", headers=h,
                    json={"variant": "hardened", "scale": 0.3, "forward_siem": False}).json()
    cmp = client.get("/api/v1/identity/compare", headers=h,
                     params={"baseline_id": b["scan_run_id"], "candidate_id": r["scan_run_id"]})
    assert cmp.status_code == 200 and cmp.json()["resolved_count"] > 0

    rem = client.get("/api/v1/identity/remediation", headers=h).json()
    item_id = rem["items"][0]["id"]
    upd = client.patch(f"/api/v1/identity/remediation/{item_id}", headers=h,
                       json={"status": "in_progress", "owner": "analyst"})
    assert upd.status_code == 200 and upd.json()["status"] == "in_progress"
