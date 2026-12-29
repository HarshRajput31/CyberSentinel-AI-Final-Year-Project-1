"""Tests for the Enterprise Digital Twin (SVC-TWIN, Phase 08).

Synthetic-only. Covers the deterministic catalog, the twin-aware lab generators,
scenario construction, deterministic replay producing a SINGLE unified incident across
email/identity/web/file/SIEM sources, precise reset, and the API + RBAC.
"""

from __future__ import annotations

from app.siem.synthetic import count_events, generate
from app.twin import replay as rp
from app.twin import seed as seed_mod
from app.twin.catalog import build_enterprise
from app.twin.integrate import twin_cast
from app.twin.scenarios import build_scenarios
from app.twin.schema import DOMAIN, AssetType

# ----------------------------- unit: catalog -----------------------------


def test_catalog_is_deterministic_and_complete() -> None:
    a = build_enterprise()
    b = build_enterprise()
    assert len(a.employees) == 100
    assert len(a.departments) == 8
    assert a.domain == DOMAIN
    # deterministic
    assert [e.emp_id for e in a.employees] == [e.emp_id for e in b.employees]
    assert [e.username for e in a.employees] == [e.username for e in b.employees]
    # every employee has a canonical UPN/email on the reserved domain + a workstation
    assert all(e.upn.endswith(f"@{DOMAIN}") for e in a.employees)
    assert all(e.email.endswith(f"@{DOMAIN}") for e in a.employees)
    assert all(e.workstation.startswith("WS-") for e in a.employees)
    # assets include servers, web apps, cloud and email infra, with classifications
    types = {t.value for t in AssetType}
    present = {a2.asset_type.value for a2 in a.assets}
    assert types == present
    assert any(a2.classification.value == "crown_jewel" for a2 in a.assets)
    assert a.admins and a.policies


def test_usernames_are_unique() -> None:
    ent = build_enterprise()
    usernames = [e.username for e in ent.employees]
    assert len(usernames) == len(set(usernames))


# ----------------------------- unit: twin-aware generators -----------------------------


def test_siem_generator_is_twin_aware() -> None:
    cast = twin_cast()
    bundle = generate(scale=0.02, seed=5, cast=cast)
    assert count_events(bundle) > 0
    # windows events should reference twin hosts/users
    from app.siem.schema import SourceType
    win = bundle[SourceType.windows]
    assert win
    twin_hosts = set(cast.hosts) | set(cast.servers)
    assert any(ev["Computer"] in twin_hosts for ev in win)
    assert any(ev["TargetUserName"] in set(cast.usernames) for ev in win)
    # default (no cast) keeps original behaviour
    default = generate(scale=0.02, seed=5)
    assert default[SourceType.windows][0]["Computer"].startswith(("WS-", "SRV-"))


def test_phishing_generator_is_twin_aware() -> None:
    from app.phishing.synthetic import generate_corpus
    ds = generate_corpus("tuned", scale=0.3, cast=twin_cast())
    assert ds.messages
    assert all(m.recipient.endswith(f"@{DOMAIN}") for m in ds.messages)
    # default unchanged
    base = generate_corpus("tuned", scale=0.3)
    assert all(m.recipient.endswith("@corp.local") for m in base.messages)


# ----------------------------- unit: scenarios -----------------------------


def test_scenarios_reference_twin_entities_and_many_sources() -> None:
    ent = build_enterprise()
    scns = build_scenarios(ent)
    assert len(scns) >= 3
    bec = scns[0]
    sources = {e.source_type for e in bec.events}
    # the flagship scenario spans email + identity + web + file + cloud
    assert {"email", "windows", "sysmon", "nginx", "file", "cloud"} <= sources
    # entities reference real twin employees/assets
    assert bec.entities["victim"].startswith("CSE-EMP-")
    assert ent.by_username(bec.entities["victim_user"]) is not None


# ----------------------------- DB: seed / replay / reset -----------------------------


def test_seed_is_idempotent(db) -> None:
    from app.db.models.twin import TwinEmployee

    c1 = seed_mod.seed_twin(db)
    c2 = seed_mod.seed_twin(db)  # no-op second time
    assert c1 == c2 == {"employees": 100, "assets": c1["assets"], "admins": 4, "policies": 8}
    assert db.query(TwinEmployee).count() == 100


def test_scenario_replay_produces_single_unified_incident(db) -> None:
    from app.siem.detection.loader import sync_rules

    sync_rules(db)
    ent = build_enterprise()
    bec = build_scenarios(ent)[0]
    summary = rp.replay(db, bec, mode="events")
    # one incident, spanning multiple source types
    assert summary["incidents"] == 1
    assert summary["primary_incident_id"] is not None
    assert {"email", "windows", "sysmon", "nginx", "file", "cloud"} <= set(summary["sources"])

    import uuid

    from app.db.models.twin import TwinScenarioRun
    run = db.get(TwinScenarioRun, uuid.UUID(summary["scenario_run_id"]))
    ui = rp.unified_incident(db, run)
    assert ui["has_incident"] is True
    # the single incident draws alerts from at least 5 distinct telemetry sources
    assert len(ui["sources"]) >= 5
    assert ui["alert_count"] >= 5


def test_reset_removes_exactly_the_injected_data(db) -> None:
    from app.db.models.event import Event
    from app.db.models.twin import TwinScenarioRun
    from app.siem.detection.loader import sync_rules

    sync_rules(db)
    before = db.query(Event).count()
    scn = build_scenarios(build_enterprise())[0]
    summary = rp.replay(db, scn, mode="events")
    assert db.query(Event).count() > before
    deleted = rp.reset(db)
    assert deleted["events"] == summary["events_injected"]
    assert db.query(Event).count() == before
    assert db.query(TwinScenarioRun).count() == 0


# ----------------------------- API + RBAC -----------------------------


def test_api_inventory_and_scenarios(client, token_factory) -> None:
    from app.db.models.user import Role

    admin = token_factory("twin_admin", "password-123456", Role.admin)
    ah = {"Authorization": f"Bearer {admin}"}
    viewer = token_factory("twin_viewer", "password-123456", Role.viewer)
    vh = {"Authorization": f"Bearer {viewer}"}

    # viewer cannot seed; admin can
    assert client.post("/api/v1/twin/seed", json={}, headers=vh).status_code == 403
    seeded = client.post("/api/v1/twin/seed", json={}, headers=ah)
    assert seeded.status_code == 200 and seeded.json()["counts"]["employees"] == 100

    ov = client.get("/api/v1/twin/overview", headers=vh).json()
    assert ov["synthetic"] is True and ov["domain"] == DOMAIN and ov["seeded"] is True

    emps = client.get("/api/v1/twin/employees?department=Finance", headers=vh).json()
    assert emps and all(e["department"] == "Finance" for e in emps)

    assets = client.get("/api/v1/twin/assets?classification=crown_jewel", headers=vh).json()
    assert assets and all(a["classification"] == "crown_jewel" for a in assets)

    graph = client.get("/api/v1/twin/graph", headers=vh).json()
    assert graph["node_count"] > 100 and graph["edge_count"] > 0

    scns = client.get("/api/v1/twin/scenarios", headers=vh).json()
    assert len(scns) >= 3


def test_api_replay_and_unified_incident(client, token_factory) -> None:
    from app.db.models.user import Role

    admin = token_factory("twin_admin2", "password-123456", Role.admin)
    ah = {"Authorization": f"Bearer {admin}"}
    viewer = token_factory("twin_viewer2", "password-123456", Role.viewer)
    vh = {"Authorization": f"Bearer {viewer}"}

    # viewer cannot replay
    assert client.post("/api/v1/twin/scenarios/CSE-SCN-01/replay", json={}, headers=vh).status_code == 403

    r = client.post("/api/v1/twin/scenarios/CSE-SCN-01/replay", json={"mode": "events"}, headers=ah)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["incidents"] == 1
    assert len(body["sources"]) >= 5

    runs = client.get("/api/v1/twin/scenario-runs", headers=vh).json()
    assert runs
    detail = client.get(f"/api/v1/twin/scenario-runs/{runs[0]['id']}", headers=vh).json()
    assert detail["unified_incident"]["has_incident"] is True

    # reset (admin) clears scenario data
    reset = client.post("/api/v1/twin/reset", headers=ah)
    assert reset.status_code == 200 and reset.json()["reset"] is True
