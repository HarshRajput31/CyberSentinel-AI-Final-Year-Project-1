"""Tests for Phase 10 reporting & validation.

Offline/deterministic. Covers the MVP scorecard, security-posture scorecard, the
control-validation matrix + release gate, the platform/lab/agent/incident report
generators, Markdown rendering, persistence + export, and the API + RBAC.
"""

from __future__ import annotations

from app.reporting import reports, scorecard, validation
from app.siem.detection.loader import sync_rules
from app.siem.pipeline import process_bundle
from app.siem.synthetic import generate


def _seed(db) -> None:
    sync_rules(db)
    process_bundle(db, generate(scale=0.03, seed=9))


# ----------------------------- scorecard / validation -----------------------------


def test_mvp_scorecard_targets(db) -> None:
    _seed(db)
    sc = scorecard.mvp_scorecard(db)
    assert sc["total"] == 8
    assert all("met" in i and "actual" in i and "threshold" in i for i in sc["items"])
    targets = {i["target"] for i in sc["items"]}
    assert "AI agents" in targets and "Integrated laboratories" in targets
    # events capacity, rule count, labs, agents are structural and always met
    met_targets = {i["target"] for i in sc["items"] if i["met"]}
    assert {"Integrated laboratories", "AI agents", "Tested defensive detection rules"} <= met_targets


def test_validation_matrix_and_release_gate(db) -> None:
    _seed(db)
    matrix = validation.validation_matrix(db)
    assert matrix["total"] == 20
    assert all(c["status"] in ("pass", "partial", "not_tested", "fail") for c in matrix["controls"])
    # every control cites evidence
    assert all(c["evidence"] for c in matrix["controls"])
    gate = validation.release_gate(db)
    assert gate["release_status"] == "cleared"       # no critical security control fails
    assert gate["blockers"] == []


# ----------------------------- report generators -----------------------------


def test_platform_report_structure_and_markdown(db) -> None:
    _seed(db)
    rep = reports.platform_report(db)
    for key in ("executive_summary", "release", "mvp_scorecard", "security_posture",
                "validation_matrix", "attack_coverage", "severity_classification", "remediation_priorities"):
        assert key in rep
    assert rep["synthetic"] is True and rep["report_id"].startswith("REP-")
    md = reports.to_markdown(rep)
    assert "# CyberSentinel AI" in md and "## Release readiness" in md and "## MVP scorecard" in md


def test_lab_and_agent_reports(db) -> None:
    from app.agents import registry
    _seed(db)
    registry.get("A6").analyze(db, {"variant": "full"})
    l5 = reports.lab_report(db, "l5")
    assert l5["lab"] == "L5" and l5["finding_count"] >= 0
    l3 = reports.lab_report(db, "l3")           # SIEM lab report path
    assert l3["lab"] == "L3" and "alerts" in l3
    a6 = reports.agent_report(db, "A6")
    assert a6["agent_id"] == "A6" and a6["finding_count"] >= 1 and a6["evidence_coverage_pct"] == 100.0


def test_incident_report_has_evidence(db) -> None:
    import uuid

    from app.twin.catalog import build_enterprise
    from app.twin.replay import replay
    from app.twin.scenarios import build_scenarios

    sync_rules(db)
    summary = replay(db, build_scenarios(build_enterprise())[0], mode="events")
    rep = reports.incident_report(db, uuid.UUID(summary["primary_incident_id"]))
    assert rep["alert_count"] >= 5
    assert rep["evidence_references"]           # evidence-referenced
    assert rep["incident"]["key"].startswith("INC-")


def test_generate_and_persist(db) -> None:
    from app.db.models.report import ReportRun
    _seed(db)
    row = reports.generate_and_persist(db, "platform")
    assert db.query(ReportRun).count() == 1
    assert row.document["report_type"] == "platform"
    assert row.release_status in ("cleared", "blocked")


# ----------------------------- API + RBAC -----------------------------


def test_api_reports_and_rbac(client, token_factory, db) -> None:
    from app.db.models.user import Role
    _seed(db)
    db.commit()

    analyst = token_factory("rep_analyst", "password-123456", Role.analyst)
    ah = {"Authorization": f"Bearer {analyst}"}
    viewer = token_factory("rep_viewer", "password-123456", Role.viewer)
    vh = {"Authorization": f"Bearer {viewer}"}

    assert client.get("/api/v1/reports/validation", headers=vh).status_code == 200
    sc = client.get("/api/v1/reports/scorecard", headers=vh)
    assert sc.status_code == 200 and sc.json()["release"]["release_status"] == "cleared"
    assert client.get("/api/v1/reports/labs/l4", headers=vh).status_code == 200
    assert client.get("/api/v1/reports/agents/A6", headers=vh).status_code == 200
    assert client.get("/api/v1/reports/attack-coverage", headers=vh).status_code == 200

    # viewer cannot generate; analyst can
    assert client.post("/api/v1/reports/generate", json={"report_type": "platform"}, headers=vh).status_code == 403
    gen = client.post("/api/v1/reports/generate", json={"report_type": "platform"}, headers=ah)
    assert gen.status_code == 200, gen.text
    run_id = gen.json()["report_run_id"]

    runs = client.get("/api/v1/reports/runs", headers=vh)
    assert runs.status_code == 200 and len(runs.json()) >= 1
    detail = client.get(f"/api/v1/reports/runs/{run_id}", headers=vh)
    assert detail.status_code == 200 and "document" in detail.json()
    md = client.get(f"/api/v1/reports/runs/{run_id}/export?fmt=md", headers=vh)
    assert md.status_code == 200 and md.json()["format"] == "md" and "#" in md.json()["content"]
    bad = client.post("/api/v1/reports/generate", json={"report_type": "lab"}, headers=ah)
    assert bad.status_code == 400   # lab required
