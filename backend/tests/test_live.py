"""Tests for live-data integration: provenance, host parsers, live ingest + detection,
monitoring mode, and provenance separation. Deterministic; synthetic test inputs stand in
for genuine collector records (the parsers/pipeline are identical for real data)."""

from __future__ import annotations

from app.live import service as live
from app.siem.parsers import parse_record
from app.siem.schema import SourceType

# ----------------------------- unit: host parsers -----------------------------


def test_host_metric_parser_flags_high_resource() -> None:
    ev = parse_record(SourceType.host_metrics, {"timestamp": "2026-12-31T12:00:00Z", "host": "h1",
                                                "cpu_percent": 95.0, "mem_percent": 40.0, "disk_percent": 50.0})
    assert ev.source_type == SourceType.host_metrics and ev.action == "resource_high"
    normal = parse_record(SourceType.host_metrics, {"timestamp": "2026-12-31T12:00:00Z", "host": "h1",
                                                    "cpu_percent": 12.0, "mem_percent": 30.0, "disk_percent": 50.0})
    assert normal.action == "resource_sample"


def test_linux_auth_parses_iso8601_and_classic_formats() -> None:
    from app.siem.parsers import parse_linux_auth
    # modern Ubuntu 24.04 / journald ISO-8601 timestamp (real-world format)
    iso = parse_linux_auth("2026-12-31T12:25:01.593768+05:30 harsh sshd[991]: "
                           "Failed password for invalid user bob from 203.0.113.9 port 2222 ssh2")
    assert iso.action == "ssh_login_failed" and iso.user == "bob" and iso.source_ip == "203.0.113.9"
    # classic syslog timestamp still works
    classic = parse_linux_auth("Dec 31 12:25:01 harsh sshd[991]: Accepted password for alice from 10.0.0.5 port 22 ssh2")
    assert classic.action == "ssh_login" and classic.user == "alice"


def test_host_net_and_process_parsers() -> None:
    net = parse_record(SourceType.host_net, {"timestamp": "2026-12-31T12:00:00Z", "host": "h1",
                                             "status": "LISTEN", "laddr": "127.0.0.1", "lport": 8000,
                                             "pid": 123, "process": "uvicorn"})
    assert net.action == "listen" and net.dest_port == 8000 and net.process == "uvicorn"
    proc = parse_record(SourceType.host_process, {"timestamp": "2026-12-31T12:00:00Z", "host": "h1",
                                                  "pid": 1, "name": "systemd", "username": "root", "cpu_percent": 0.0})
    assert proc.action == "process_running" and proc.process == "systemd"


# ----------------------------- monitoring mode -----------------------------


def test_mode_defaults_to_demo_and_is_settable(db) -> None:
    assert live.get_mode(db) == "demo"
    assert live.classification_filter("demo") == "synthetic"
    assert live.classification_filter("live") == "live"
    assert live.classification_filter("hybrid") is None
    live.set_mode(db, "live")
    assert live.get_mode(db) == "live"


# ----------------------------- live ingest + detection -----------------------------


def test_live_ingest_tags_live_and_runs_detection(db) -> None:
    from app.db.models.event import Event
    from app.siem.detection.loader import sync_rules

    sync_rules(db)
    rec = {"timestamp": "2026-12-31T12:00:00Z", "host": "h1", "cpu_percent": 97.0,
           "mem_percent": 40.0, "disk_percent": 50.0}
    res = live.ingest_live(db, source_type="host_metrics", records=[rec], collector="host-collector")
    assert res["inserted"] == 1
    ev = db.query(Event).filter(Event.source_type == "host_metrics").first()
    assert ev.data_classification == "live" and ev.collector == "host-collector"
    # the host_high_resource rule fires on live telemetry
    assert res["alerts_created"] >= 1


def test_live_and_synthetic_are_separated(db) -> None:
    from app.db.models.event import Event
    from app.siem.pipeline import process_bundle
    from app.siem.synthetic import generate

    # synthetic (demo) data
    process_bundle(db, generate(scale=0.02, seed=5))
    # live data
    live.ingest_live(db, source_type="host_metrics",
                     records=[{"timestamp": "2026-12-31T12:00:00Z", "host": "h1", "cpu_percent": 20.0,
                               "mem_percent": 30.0, "disk_percent": 40.0}], collector="c")
    live_n = db.query(Event).filter(Event.data_classification == "live").count()
    synth_n = db.query(Event).filter(Event.data_classification == "synthetic").count()
    assert live_n >= 1 and synth_n >= 1

    status = live.live_source_status(db)
    assert status["live_events"] == live_n and status["synthetic_events"] == synth_n
    hm = next(s for s in status["sources"] if s["source_type"] == "host_metrics")
    assert hm["status"] == "connected" and hm["event_count"] >= 1
    auth = next(s for s in status["sources"] if s["source_type"] == "linux_auth")
    assert auth["status"] == "not_connected"      # honest: no live auth ingested


# ----------------------------- resource metric fix -----------------------------


def test_cpu_sample_is_sane() -> None:
    from app.services.monitoring import sample_resources
    r = sample_resources()
    assert 0.0 <= r.cpu_percent <= 100.0 and r.cpu_count >= 1


# ----------------------------- API + RBAC -----------------------------


def test_api_mode_ingest_status_and_rbac(client, token_factory, db) -> None:
    from app.db.models.user import Role
    from app.siem.detection.loader import sync_rules

    sync_rules(db)
    db.commit()
    admin = token_factory("live_admin", "password-123456", Role.admin)
    ah = {"Authorization": f"Bearer {admin}"}
    viewer = token_factory("live_viewer", "password-123456", Role.viewer)
    vh = {"Authorization": f"Bearer {viewer}"}

    assert client.get("/api/v1/live/mode", headers=vh).json()["mode"] == "demo"
    # viewer cannot change mode or ingest
    assert client.put("/api/v1/live/mode", json={"mode": "hybrid"}, headers=vh).status_code == 403
    assert client.post("/api/v1/live/ingest", json={"source_type": "host_metrics", "records": []},
                       headers=vh).status_code == 403

    assert client.put("/api/v1/live/mode", json={"mode": "hybrid"}, headers=ah).json()["mode"] == "hybrid"

    rec = {"timestamp": "2026-12-31T12:00:00Z", "host": "h1", "cpu_percent": 96.0,
           "mem_percent": 40.0, "disk_percent": 50.0}
    r = client.post("/api/v1/live/ingest", json={"source_type": "host_metrics", "collector": "c", "records": [rec]},
                    headers=ah)
    assert r.status_code == 200 and r.json()["inserted"] == 1

    st = client.get("/api/v1/live/status", headers=vh).json()
    assert st["live_events"] >= 1
    # events filtered to live provenance
    ev = client.get("/api/v1/events?classification=live", headers=vh).json()
    assert ev["total"] >= 1 and all(e["data_classification"] == "live" for e in ev["items"])

    bad = client.post("/api/v1/live/ingest", json={"source_type": "nonsense", "records": [rec]}, headers=ah)
    assert bad.status_code == 400
