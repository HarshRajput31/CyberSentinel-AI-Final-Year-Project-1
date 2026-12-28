"""Tests for the Web Application Security & WAF Defense lab (SVC-WEBSEC, Phase 04).

All data is synthetic. No external systems are contacted.
"""

from __future__ import annotations

import uuid

from app.db.models.user import Role
from app.websec import anomaly, config_review, detectors, http_analysis, masking, posture, waf
from app.websec.fixtures import load_fixture_set
from app.websec.scan import run_scan
from app.websec.schema import MaskingCase
from app.websec.synthetic import build_masking_cases, generate_scan_data

# --------------------------------------------------------------------------- unit


def test_config_review_headers_and_tls_baseline():
    profile, txns, _ = generate_scan_data("baseline", scale=0.2)
    header_findings = config_review.review_headers(profile, txns)
    names = {f.target for f in header_findings}
    assert "content-security-policy" in names
    assert "strict-transport-security" in names
    tls_findings = config_review.review_tls(profile)
    assert any("Deprecated TLS" in f.title for f in tls_findings)
    score, grade = config_review.tls_grade(profile)
    assert score < 80 and grade in ("C", "D", "F")


def test_config_review_remediated_is_clean():
    profile, txns, _ = generate_scan_data("remediated", scale=0.2)
    assert config_review.review_headers(profile, txns) == []
    assert config_review.review_tls(profile) == []
    assert config_review.review_session(profile) == []
    assert config_review.review_authz(profile, txns) == []
    score, grade = config_review.header_grade(profile, txns)
    assert score == 100 and grade == "A"


def test_session_and_authz_findings():
    profile, txns, _ = generate_scan_data("baseline", scale=0.2)
    session = config_review.review_session(profile)
    assert any("HttpOnly" in f.title for f in session)
    assert any("Secure" in f.title for f in session)
    authz = config_review.review_authz(profile, txns)
    assert any(f.severity.value == "critical" for f in authz)


def test_anomaly_detection_signatures():
    _, txns, _ = generate_scan_data("baseline", scale=0.3)
    findings = anomaly.detect_anomalies(txns)
    types = {f.title.split(" ")[0].lower() for f in findings}
    titles = " ".join(f.title.lower() for f in findings)
    assert "sql" in titles and "xss" in titles and "traversal" in titles
    assert findings, types


def test_waf_classification_and_false_positives():
    _, txns, _ = generate_scan_data("baseline", scale=0.4)
    summary = waf.classify(txns)
    assert summary["total_decisions"] > 0
    assert "block" in summary["by_decision"]
    eff = summary["effectiveness"]
    assert eff["true_positive"] >= 0 and eff["recall"] is not None
    fps = waf.false_positive_findings(txns)
    assert fps, "baseline WAF blocks a benign 'select' search => candidate FP"


def test_detectors_pii_and_secrets():
    assert detectors.scan_secrets('config: AKIAIOSFODNN7EXAMPLE') == ["aws_access_key"]
    assert "stack_trace" in detectors.scan_internal_leaks("Traceback (most recent call last):")
    assert detectors.value_leaks('{"ssn":"900-55-0001"}', "900-55-0001")
    assert not detectors.value_leaks('{"ssn":"***-**-0001"}', "900-55-0001")
    assert detectors.looks_masked("***-**-0001")


def test_masking_validation_pass_and_fail():
    fail_cases = build_masking_cases("baseline")
    results, findings = masking.validate_masking(fail_cases)
    assert masking.masking_pass_rate(results) == 0.0
    assert len(findings) == len(fail_cases)

    pass_cases = build_masking_cases("remediated")
    results2, findings2 = masking.validate_masking(pass_cases)
    assert masking.masking_pass_rate(results2) == 100.0
    assert findings2 == []


def test_masking_edge_case_not_required():
    case = MaskingCase(case_id="x", field="email", raw_value="a@b.test",
                       response_body='{"email":"a@b.test"}', should_mask=False)
    results, findings = masking.validate_masking([case])
    assert results[0]["passed"] is True
    assert findings == []


def test_exposure_detection():
    _, txns, _ = generate_scan_data("baseline", scale=0.3)
    sensitive = {"/api/users/:id", "/api/orders", "/admin"}
    findings = masking.detect_exposure(txns, sensitive)
    kinds = {f.target.split(":")[1] for f in findings}  # secret | internal | pii
    assert "secret" in kinds and "pii" in kinds


def test_http_inventory_and_errors():
    profile, txns, _ = generate_scan_data("baseline", scale=0.3)
    inv = http_analysis.build_inventory(profile, txns)
    assert any(e["path"] == "/api/users/:id" for e in inv)
    errors = http_analysis.error_monitoring(txns)
    assert errors["total_requests"] == len(txns)
    assert 0.0 <= errors["error_rate_pct"] <= 100.0


def test_posture_monotonic():
    pb, tb, cb = generate_scan_data("baseline", scale=0.3)
    fb, _, mb = _run_analyzers(pb, tb, cb)
    pr, tr, cr = generate_scan_data("remediated", scale=0.3)
    fr, _, mr = _run_analyzers(pr, tr, cr)
    assert mr["posture"]["score"] > mb["posture"]["score"]
    assert mb["posture"]["grade"] == "F"


def _run_analyzers(p, t, c):
    from app.websec.scan import _analyze

    return _analyze(p, t, c)


def test_posture_method_documented():
    out = posture.score(header_score=100, tls_score=100, masking_pass_rate=100.0,
                        waf_recall_pct=100.0, findings=[])
    assert out["score"] == 100 and out["grade"] == "A"
    assert "findings_health" in out["method"]


def test_fixtures_load_and_match_generator():
    for variant in ("baseline", "remediated"):
        profile, txns, cases = load_fixture_set(variant)
        assert txns and cases
        assert profile.name == "synthetic-shop"


# --------------------------------------------------------------------- integration


def test_scan_persists_and_tracks_remediation(db):
    base = run_scan(db, variant="baseline", scale=0.3, forward_siem=False)
    db.commit()
    assert base["findings"] > 0
    assert base["posture_grade"] == "F"
    assert base["remediation"]["opened"] == base["findings"]

    rem = run_scan(db, variant="remediated", scale=0.3, forward_siem=False)
    db.commit()
    assert rem["posture_score"] > base["posture_score"]
    assert rem["remediation"]["resolved"] > 0
    assert rem["masking_pass_rate"] == 100.0


def test_before_after_and_regression(db):
    from app.websec import remediation

    base = run_scan(db, variant="baseline", scale=0.3, forward_siem=False)
    rem = run_scan(db, variant="remediated", scale=0.3, forward_siem=False)
    db.commit()
    ba = remediation.before_after(db, uuid.UUID(base["scan_run_id"]), uuid.UUID(rem["scan_run_id"]))
    assert ba["score_delta"] > 0
    assert ba["resolved_count"] > 0
    reg = remediation.regression_check(db, uuid.UUID(base["scan_run_id"]), uuid.UUID(rem["scan_run_id"]))
    assert reg["passed"] is True  # remediated introduces no new findings vs baseline


def test_scan_integrates_with_siem(db):
    from sqlalchemy import func, select

    from app.db.models.event import Event

    run_scan(db, variant="baseline", scale=0.2, forward_siem=True)
    db.commit()
    event_count = db.scalar(select(func.count()).select_from(Event)) or 0
    assert event_count > 0  # web traffic forwarded into the central SIEM


# --------------------------------------------------------------------------- API


def test_api_scan_requires_analyst(client, token_factory):
    viewer = token_factory("v_web", "pw-viewer-123", Role.viewer)
    res = client.post("/api/v1/websec/scan", headers={"Authorization": f"Bearer {viewer}"},
                      json={"variant": "baseline", "scale": 0.2, "forward_siem": False})
    assert res.status_code == 403


def test_api_scan_and_read_flow(client, token_factory):
    analyst = token_factory("a_web", "pw-analyst-123", Role.analyst)
    h = {"Authorization": f"Bearer {analyst}"}
    res = client.post("/api/v1/websec/scan", headers=h,
                      json={"variant": "baseline", "scale": 0.3, "forward_siem": False})
    assert res.status_code == 200, res.text
    scan_id = res.json()["scan_run_id"]

    runs = client.get("/api/v1/websec/runs", headers=h)
    assert runs.status_code == 200 and runs.json()["total"] >= 1

    dash = client.get("/api/v1/websec/dashboard", headers=h)
    assert dash.status_code == 200 and dash.json()["has_data"] is True

    findings = client.get(f"/api/v1/websec/runs/{scan_id}/findings", headers=h)
    assert findings.status_code == 200 and len(findings.json()) > 0
    # findings sorted most-severe first
    sev = [f["severity"] for f in findings.json()]
    assert sev[0] in ("critical", "high")

    masking_res = client.get(f"/api/v1/websec/runs/{scan_id}/masking", headers=h)
    assert masking_res.status_code == 200 and len(masking_res.json()) == 4

    rem = client.get("/api/v1/websec/remediation", headers=h)
    assert rem.status_code == 200 and rem.json()["total"] > 0


def test_api_compare_and_remediation_update(client, token_factory):
    analyst = token_factory("a_web2", "pw-analyst-123", Role.analyst)
    h = {"Authorization": f"Bearer {analyst}"}
    b = client.post("/api/v1/websec/scan", headers=h,
                    json={"variant": "baseline", "scale": 0.3, "forward_siem": False}).json()
    r = client.post("/api/v1/websec/scan", headers=h,
                    json={"variant": "remediated", "scale": 0.3, "forward_siem": False}).json()
    cmp = client.get("/api/v1/websec/compare", headers=h,
                     params={"baseline_id": b["scan_run_id"], "candidate_id": r["scan_run_id"]})
    assert cmp.status_code == 200
    assert cmp.json()["score_delta"] > 0 and cmp.json()["resolved_count"] > 0

    rem = client.get("/api/v1/websec/remediation", headers=h).json()
    item_id = rem["items"][0]["id"]
    upd = client.patch(f"/api/v1/websec/remediation/{item_id}", headers=h,
                       json={"status": "in_progress", "owner": "analyst", "notes": "triaging"})
    assert upd.status_code == 200 and upd.json()["status"] == "in_progress"
