"""Tests for the A4 SOC agent + SVC-LLM gateway (Phase 09).

All offline (llm_enabled is false in tests) → deterministic rationales, no egress.
Covers redaction, the gateway status + offline fallback, deterministic triage
(verdict/severity/confidence/features), de-duplication, incident case notes, and the
API + RBAC.
"""

from __future__ import annotations

from app.llm import gateway, redaction
from app.siem.detection.loader import sync_rules
from app.siem.pipeline import process_bundle
from app.siem.schema import SourceType

# ----------------------------- unit: redaction -----------------------------


def test_redaction_masks_pii_and_secrets() -> None:
    text = "mail bob.smith@corp.example token sk-ABCDEF1234567890 password: hunter2 acct 123456789 host WS-0007 ip 10.10.1.5"
    out, n = redaction.redact(text)
    assert "bob.smith" not in out and "@corp.example" in out   # local part masked, domain kept
    assert "sk-ABCDEF1234567890" not in out
    assert "hunter2" not in out
    assert "123456789" not in out
    assert "WS-0007" in out and "10.10.1.5" in out             # analytic context preserved
    assert n >= 4


# ----------------------------- unit: gateway -----------------------------


def test_gateway_is_offline_by_default() -> None:
    st = gateway.gateway_status()
    assert st["active"] is False and st["backend"] == "offline" and st["redaction"] is True


def test_gateway_offline_rationale_is_deterministic() -> None:
    facts = {"rule": "nginx_sqli", "primary_entity": "source_ip=203.0.113.9", "verdict": "malicious",
             "suggested_severity": "high", "related_alert_count": 2, "attack_technique": "T1190",
             "recommended_action": "escalate"}
    r1 = gateway.explain(facts)
    r2 = gateway.explain(facts)
    assert r1.backend == "offline" and r1.text == r2.text
    assert "malicious" in r1.text and "escalate" in r1.text


# ----------------------------- DB: triage -----------------------------


def _ingest_sqli(db) -> None:
    sync_rules(db)
    line = '203.0.113.9 - - [20/Dec/2026:10:00:00 +0000] "GET /p?id=1+union+select+1 HTTP/1.1" 200 1 "-" "sqlmap"'
    process_bundle(db, {SourceType.nginx: [line]})


def test_triage_alert_is_deterministic_and_advances_status(db) -> None:
    from app.agents import soc_analyst
    from app.db.models.agent import AgentFindingRow
    from app.db.models.alert import Alert

    _ingest_sqli(db)
    alert = db.query(Alert).filter(Alert.rule_slug == "nginx_sqli").first()
    assert alert is not None and alert.status == "new"

    finding = soc_analyst.triage_alert(db, alert)
    assert finding.agent_id == "A4"
    assert finding.verdict in ("malicious", "suspicious", "benign")
    assert 0.3 <= finding.confidence <= 0.98
    assert finding.features["rule"] == "nginx_sqli"
    assert finding.model_meta["backend"] == "offline"
    assert finding.rationale and finding.recommended_action
    assert alert.status == "triaged"
    assert db.query(AgentFindingRow).filter_by(item_ref=str(alert.id)).count() == 1


def test_triage_detects_duplicates(db) -> None:
    from app.agents import soc_analyst
    from app.db.models.alert import Alert

    _ingest_sqli(db)
    # a second alert on the same rule + source_ip (different URL/event)
    line2 = '203.0.113.9 - - [20/Dec/2026:10:05:00 +0000] "GET /x?q=1+union+select+2 HTTP/1.1" 200 1 "-" "sqlmap"'
    process_bundle(db, {SourceType.nginx: [line2]})
    alerts = db.query(Alert).filter(Alert.rule_slug == "nginx_sqli").order_by(Alert.created_at).all()
    assert len(alerts) >= 2

    first = soc_analyst.triage_alert(db, alerts[0])
    second = soc_analyst.triage_alert(db, alerts[1])
    assert first.features["duplicate_of"] is None
    assert second.features["duplicate_of"] is not None  # same rule+entity signature


def test_triage_attaches_case_note_to_incident(db) -> None:
    from app.agents import soc_analyst
    from app.db.models.alert import Alert
    from app.db.models.incident import CaseNote
    from app.twin.catalog import build_enterprise
    from app.twin.replay import replay
    from app.twin.scenarios import build_scenarios

    sync_rules(db)
    scn = build_scenarios(build_enterprise())[0]
    summary = replay(db, scn, mode="events")
    assert summary["incidents"] == 1
    # triage an alert that belongs to the unified incident
    alert = db.query(Alert).filter(Alert.incident_id.isnot(None)).first()
    assert alert is not None
    soc_analyst.triage_alert(db, alert)
    assert db.query(CaseNote).filter(CaseNote.author_label == "A4").count() >= 1


# ----------------------------- API + RBAC -----------------------------


def test_api_gateway_status_and_triage(client, token_factory, db) -> None:
    from app.db.models.alert import Alert
    from app.db.models.user import Role

    _ingest_sqli(db)
    db.commit()
    alert = db.query(Alert).filter(Alert.rule_slug == "nginx_sqli").first()

    analyst = token_factory("soc_analyst", "password-123456", Role.analyst)
    ah = {"Authorization": f"Bearer {analyst}"}
    viewer = token_factory("soc_viewer", "password-123456", Role.viewer)
    vh = {"Authorization": f"Bearer {viewer}"}

    st = client.get("/api/v1/soc/gateway", headers=vh)
    assert st.status_code == 200 and st.json()["backend"] == "offline"

    # viewer cannot triage
    assert client.post("/api/v1/soc/triage", json={"alert_id": str(alert.id)}, headers=vh).status_code == 403

    r = client.post("/api/v1/soc/triage", json={"alert_id": str(alert.id)}, headers=ah)
    assert r.status_code == 200, r.text
    assert r.json()["agent_id"] == "A4" and r.json()["verdict"] in ("malicious", "suspicious", "benign")

    findings = client.get("/api/v1/soc/findings", headers=vh)
    assert findings.status_code == 200 and len(findings.json()) >= 1

    batch = client.post("/api/v1/soc/triage-batch", json={"limit": 10}, headers=ah)
    assert batch.status_code == 200 and "by_verdict" in batch.json()
