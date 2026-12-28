"""SIEM tests (FR-010/011/012/013 -> TC-010/011/012/013)."""

from __future__ import annotations

from app.db.models.user import Role
from app.siem.detection import sigma
from app.siem.detection.engine import run_detection
from app.siem.detection.loader import sync_rules
from app.siem.ingest import ingest_records
from app.siem.parsers import parse_record
from app.siem.schema import SourceType
from app.siem.search import EventFilters, search_events


def _auth(t: str) -> dict:
    return {"Authorization": f"Bearer {t}"}


# --- unit: parsers --------------------------------------------------------------

def test_parse_nginx_line():
    line = '203.0.113.5 - - [25/Dec/2026:10:00:00 +0000] "GET /a?q=1 HTTP/1.1" 200 12 "-" "curl/8"'
    ev = parse_record(SourceType.nginx, line)
    assert ev.source_type == SourceType.nginx
    assert ev.source_ip == "203.0.113.5"
    assert ev.url == "/a?q=1"
    assert ev.outcome.value == "success"


def test_parse_linux_failed_password():
    line = "Dec 25 10:00:00 SRV-01 sshd[123]: Failed password for root from 1.2.3.4 port 22 ssh2"
    ev = parse_record(SourceType.linux_auth, line)
    assert ev.action == "ssh_login_failed"
    assert ev.user == "root"
    assert ev.source_ip == "1.2.3.4"


def test_parse_windows_failed_logon():
    ev = parse_record(SourceType.windows, {"EventID": "4625", "TimeCreated": "2026-12-25T10:00:00Z", "Computer": "WS-1", "TargetUserName": "bob"})
    assert ev.action == "logon_failed"
    assert ev.outcome.value == "failure"


# --- unit: sigma evaluator ------------------------------------------------------

def test_sigma_contains_and_condition():
    detection = {"sel": {"url|contains": ["union", "select"]}, "condition": "sel"}
    assert sigma.evaluate(detection, {"url": "/x?id=1 union select 2"}) is True
    assert sigma.evaluate(detection, {"url": "/home"}) is False


def test_sigma_and_not():
    detection = {"sel": {"action": "logon_failed"}, "flt": {"user": "svc"}, "condition": "sel and not flt"}
    assert sigma.evaluate(detection, {"action": "logon_failed", "user": "alice"}) is True
    assert sigma.evaluate(detection, {"action": "logon_failed", "user": "svc"}) is False


# --- integration: ingest / dedup / detect / search / correlate ------------------

def test_ingest_is_idempotent(db):
    raw = {"EventID": "4625", "TimeCreated": "2026-12-25T10:00:00Z", "Computer": "WS-1", "TargetUserName": "bob", "IpAddress": "9.9.9.9"}
    r1 = ingest_records(db, SourceType.windows, [raw, raw])  # intra-batch dup
    assert r1.inserted == 1 and r1.duplicates == 1
    r2 = ingest_records(db, SourceType.windows, [raw])       # cross-call dup
    assert r2.inserted == 0 and r2.duplicates == 1


def test_detection_creates_alert_for_sqli(db):
    assert sync_rules(db) == 25
    line = '1.2.3.4 - - [25/Dec/2026:10:00:00 +0000] "GET /p?id=1+union+select+1 HTTP/1.1" 403 1 "-" "curl/8"'
    res = ingest_records(db, SourceType.nginx, [line])
    det = run_detection(db, event_ids=res.new_event_ids)
    assert det.alerts_created >= 1


def test_search_filters_and_fulltext(db):
    ingest_records(db, SourceType.nginx, [
        '1.1.1.1 - - [25/Dec/2026:10:00:00 +0000] "GET /union-select HTTP/1.1" 200 1 "-" "x"',
        '2.2.2.2 - - [25/Dec/2026:10:00:01 +0000] "GET /home HTTP/1.1" 200 1 "-" "x"',
    ])
    items, total = search_events(db, EventFilters(source_type="nginx"))
    assert total == 2
    items, total = search_events(db, EventFilters(source_ip="1.1.1.1"))
    assert total == 1


# --- API: end-to-end via generate ----------------------------------------------

def test_siem_pipeline_via_api(client, token_factory):
    admin = token_factory("siemadmin", "password-123456", Role.admin)
    gen = client.post("/api/v1/siem/generate", headers=_auth(admin), json={"scale": 0.1, "seed": 7})
    assert gen.status_code == 200, gen.text
    body = gen.json()
    assert body["generated_raw"] > 500
    assert body["detection"]["alerts_created"] > 0

    stats = client.get("/api/v1/siem/stats", headers=_auth(admin)).json()
    assert stats["events"] > 500 and stats["alerts"] > 0 and stats["enabled_rules"] == 25

    # event search
    ev = client.get("/api/v1/events?source_type=nginx&limit=5", headers=_auth(admin))
    assert ev.status_code == 200 and ev.json()["total"] > 0

    # alerts + incident detail
    alerts = client.get("/api/v1/alerts?limit=5", headers=_auth(admin)).json()
    assert alerts["total"] > 0
    inc = client.get("/api/v1/incidents?limit=1", headers=_auth(admin)).json()
    if inc["total"]:
        iid = inc["items"][0]["id"]
        detail = client.get(f"/api/v1/incidents/{iid}", headers=_auth(admin)).json()
        assert "timeline" in detail and isinstance(detail["alerts"], list)

    # coverage + posture + ioc
    cov = client.get("/api/v1/siem/coverage", headers=_auth(admin)).json()
    assert cov["enabled_rule_count"] == 25 and cov["tactic_coverage_pct"] > 0
    posture = client.get("/api/v1/siem/posture", headers=_auth(admin)).json()
    assert 0 <= posture["score"] <= 100 and posture["grade"] in list("ABCDF")

    # IOC analysis over a source_ip that appears in stored events
    sample = client.get("/api/v1/events?source_ip=&limit=50", headers=_auth(admin)).json()
    ip = next((e["source_ip"] for e in sample["items"] if e["source_ip"]), None)
    assert ip is not None
    ioc = client.get(f"/api/v1/siem/ioc?type=ip&value={ip}", headers=_auth(admin)).json()
    assert ioc["seen"] is True and ioc["event_count"] >= 1 and ioc["risk"] in ("low", "medium", "high")


def test_generate_requires_admin(client, token_factory):
    viewer = token_factory("siemviewer", "password-123456", Role.viewer)
    r = client.post("/api/v1/siem/generate", headers=_auth(viewer), json={"scale": 0.1})
    assert r.status_code == 403


def test_events_readable_by_viewer(client, token_factory):
    viewer = token_factory("siemviewer2", "password-123456", Role.viewer)
    assert client.get("/api/v1/events", headers=_auth(viewer)).status_code == 200


def test_prerecorded_fixtures_parse_and_ingest(db):
    """Every prerecorded fixture file parses with no errors (FR-010)."""
    import json
    from pathlib import Path

    fixtures = Path(__file__).resolve().parents[2] / "synthetic_data" / "fixtures"
    assert fixtures.is_dir(), "fixtures directory missing"
    text_sources = {SourceType.nginx, SourceType.linux_auth}
    total = 0
    for source in SourceType:
        suffix = "log" if source in text_sources else "jsonl"
        path = fixtures / f"{source.value}.{suffix}"
        assert path.is_file(), f"missing fixture {path.name}"
        lines = [ln for ln in path.read_text().splitlines() if ln.strip()]
        raws = lines if source in text_sources else [json.loads(ln) for ln in lines]
        res = ingest_records(db, source, raws)
        assert res.errors == 0, f"{source.value} had parse errors"
        assert res.parsed == len(raws)
        total += res.inserted
    assert total > 0
