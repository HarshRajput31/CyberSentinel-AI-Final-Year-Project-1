"""Tests for the AI agents A1–A6 (Phase 09B).

Offline SVC-LLM (deterministic). Covers the roster, each specialist producing
evidence-backed findings on the AgentFinding contract from its real lab service, the
AgentFinding evidence/confidence invariants, A1 Commander orchestration + cross-lab
correlation + failure isolation, resource limits, reproducibility, persistence, and the
API + permission boundaries.
"""

from __future__ import annotations

from app.agents import commander, registry
from app.agents.base import BaseAgent, verdict_from_severity
from app.agents.schema import AgentFinding
from app.core.config import settings
from app.siem.detection.loader import sync_rules
from app.siem.pipeline import process_bundle
from app.siem.schema import SourceType

_VERDICTS = {"malicious", "suspicious", "benign"}


def _seed_alerts(db) -> None:
    sync_rules(db)
    line = '203.0.113.9 - - [20/Dec/2026:10:00:00 +0000] "GET /p?id=1+union+select+1 HTTP/1.1" 200 1 "-" "sqlmap"'
    process_bundle(db, {SourceType.nginx: [line]})


# ----------------------------- unit -----------------------------


def test_roster_lists_all_six_agents() -> None:
    ids = [r["agent_id"] for r in registry.roster()]
    assert ids == ["A1", "A2", "A3", "A4", "A5", "A6"]
    assert all(r["status"] == "live" for r in registry.roster())


def test_verdict_mapping_is_consistent() -> None:
    assert verdict_from_severity("critical") == "malicious"
    assert verdict_from_severity("medium") == "suspicious"
    assert verdict_from_severity("low") == "benign"


def test_evidence_validation_rejects_malformed() -> None:
    kept = BaseAgent._validate_evidence([
        {"type": "artifact", "value": "abc"},     # valid
        {"type": "x"},                            # no id/ref/value/key → dropped
        {"ref": "y"},                             # no type → dropped
        "nope",                                   # not a dict → dropped
    ])
    assert kept == [{"type": "artifact", "value": "abc"}]


# ----------------------------- specialists (real lab services) -----------------------------


def _assert_valid(findings: list[AgentFinding], agent_id: str) -> None:
    assert findings, f"{agent_id} produced no findings"
    assert len(findings) <= settings.agent_max_findings_per_agent      # resource limit
    for f in findings:
        assert f.agent_id == agent_id
        assert f.verdict in _VERDICTS
        assert 0.3 <= f.confidence <= 0.98
        assert f.evidence and all(e.get("type") for e in f.evidence)   # evidence references present
        assert f.rationale
        assert f.model_meta.get("backend") == "offline"


def test_identity_agent_a2(db) -> None:
    _assert_valid(registry.get("A2").analyze(db, {"variant": "baseline"}), "A2")


def test_web_agent_a3(db) -> None:
    _assert_valid(registry.get("A3").analyze(db, {"variant": "baseline"}), "A3")


def test_phishing_agent_a5(db) -> None:
    _assert_valid(registry.get("A5").analyze(db, {"variant": "tuned"}), "A5")


def test_malware_agent_a6(db) -> None:
    _assert_valid(registry.get("A6").analyze(db, {"variant": "full"}), "A6")


def test_soc_agent_a4(db) -> None:
    _seed_alerts(db)
    findings = registry.get("A4").analyze(db, {})
    assert findings and all(f.agent_id == "A4" and f.verdict in _VERDICTS for f in findings)


def test_specialist_is_reproducible(db) -> None:
    a = registry.get("A6").analyze(db, {"variant": "full"})
    b = registry.get("A6").analyze(db, {"variant": "full"})
    assert [f.item_ref for f in a] == [f.item_ref for f in b]


# ----------------------------- A1 Commander orchestration -----------------------------


def test_commander_sweep_aggregates_and_correlates(db) -> None:
    from app.db.models.agent import AgentRun

    _seed_alerts(db)
    summary = commander.orchestrate(db)
    assert set(summary["agents_dispatched"]) == {"A2", "A3", "A4", "A5", "A6"}
    assert summary["finding_count"] > 0
    assert set(summary["by_agent"]) >= {"A2", "A3", "A4", "A5", "A6"}
    assert summary["errors"] == []
    assert db.query(AgentRun).count() == 1
    # the deterministic summary (offline) reflects the aggregation
    assert "A1 Commander dispatched" in summary["summary"]


def test_commander_isolates_unknown_agent(db) -> None:
    # unknown ids are filtered; the sweep still runs the valid ones
    summary = commander.orchestrate(db, agent_ids=["A2", "ZZ"])
    assert summary["agents_dispatched"] == ["A2"]


# ----------------------------- API + permission boundaries -----------------------------


def test_api_roster_analyze_and_sweep(client, token_factory) -> None:
    from app.db.models.user import Role

    analyst = token_factory("agent_analyst", "password-123456", Role.analyst)
    ah = {"Authorization": f"Bearer {analyst}"}
    viewer = token_factory("agent_viewer", "password-123456", Role.viewer)
    vh = {"Authorization": f"Bearer {viewer}"}

    roster = client.get("/api/v1/agents", headers=vh)
    assert roster.status_code == 200 and len(roster.json()) == 6

    # viewer cannot run an agent or a sweep
    assert client.post("/api/v1/agents/A5/analyze", json={}, headers=vh).status_code == 403
    assert client.post("/api/v1/agents/commander/sweep", json={}, headers=vh).status_code == 403

    r = client.post("/api/v1/agents/A5/analyze", json={"variant": "tuned"}, headers=ah)
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True and len(r.json()["findings"]) >= 1

    sweep = client.post("/api/v1/agents/commander/sweep", json={}, headers=ah)
    assert sweep.status_code == 200
    assert sweep.json()["finding_count"] > 0
    assert sweep.json()["agent_run_id"]

    runs = client.get("/api/v1/agents/runs", headers=vh)
    assert runs.status_code == 200 and len(runs.json()) >= 1
    finds = client.get("/api/v1/agents/findings?agent_id=A5", headers=vh)
    assert finds.status_code == 200 and all(f["agent_id"] == "A5" for f in finds.json())


def test_api_unknown_agent_404(client, token_factory) -> None:
    from app.db.models.user import Role

    analyst = token_factory("agent_analyst2", "password-123456", Role.analyst)
    ah = {"Authorization": f"Bearer {analyst}"}
    assert client.post("/api/v1/agents/A9/analyze", json={}, headers=ah).status_code == 404
