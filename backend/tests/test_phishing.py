"""Tests for the L4 phishing-detection lab (SVC-PHISH, Phase 06).

Defensive, synthetic-data-only. Covers feature extraction, leakage-free splitting,
measured metrics, dataset-quality findings, the scan pipeline, SIEM integration, the
API surface + RBAC, and the local-only awareness simulation.
"""

from __future__ import annotations

from app.phishing import dataset as dataset_mod
from app.phishing import model as model_mod
from app.phishing.attachments import attachment_features, dangerous_attachments
from app.phishing.awareness import simulate_campaign
from app.phishing.headers import auth_summary
from app.phishing.metrics import compute_metrics
from app.phishing.scan import analyze, run_scan
from app.phishing.schema import AttachmentMeta, AuthResult, EmailMessage, Label
from app.phishing.synthetic import generate_corpus
from app.phishing.urls import analyze_url, url_features

# ----------------------------- unit: feature extraction -----------------------------


def test_url_features_flag_lookalike_and_ip() -> None:
    a = analyze_url("http://corpbamk.zip/verify")
    assert a["lookalike_brand"] is True
    assert a["suspicious_tld"] is True
    b = analyze_url("http://198.51.100.23/login.php")
    assert b["is_ip"] is True
    legit = analyze_url("https://acmecloud.example/blog")
    assert legit["is_ip"] is False and legit["lookalike_brand"] is False


def test_attachment_features_detect_executable_and_double_ext() -> None:
    m = EmailMessage(msg_id="x", attachments=[
        AttachmentMeta(filename="invoice.pdf.exe"),
        AttachmentMeta(filename="macro.xlsm"),
    ])
    f = attachment_features(m)
    assert f["att_has_executable"] == 1.0
    assert f["att_has_macro"] == 1.0
    assert f["att_has_double_ext"] == 1.0
    assert dangerous_attachments(m)


def test_auth_summary_interprets_dmarc_fail() -> None:
    m = EmailMessage(msg_id="x", spf=AuthResult.fail, dkim=AuthResult.none, dmarc=AuthResult.fail)
    s = auth_summary(m)
    assert s["dmarc_fail"] and s["any_auth_fail"]


def test_url_features_empty_when_no_urls() -> None:
    m = EmailMessage(msg_id="x")
    f = url_features(m)
    assert f["url_count"] == 0.0 and f["url_has_ip"] == 0.0


# ----------------------------- unit: metrics -----------------------------


def test_compute_metrics_confusion_and_rates() -> None:
    y_true = [1, 1, 0, 0]
    y_score = [0.9, 0.4, 0.2, 0.8]  # one FN (0.4), one FP (0.8)
    m = compute_metrics(y_true, y_score, threshold=0.5)
    cm = m["confusion_matrix"]
    assert cm == {"tn": 1, "fp": 1, "fn": 1, "tp": 1}
    assert m["false_positive_rate"] == 0.5
    assert m["false_negative_rate"] == 0.5


def test_compute_metrics_roc_auc_nan_single_class() -> None:
    m = compute_metrics([1, 1, 1], [0.9, 0.8, 0.7], threshold=0.5)
    assert m["roc_auc"] != m["roc_auc"]  # NaN


# ----------------------------- unit: dataset quality -----------------------------


def test_baseline_corpus_is_imbalanced_and_tuned_is_balanced() -> None:
    base_q = dataset_mod.assess_quality(generate_corpus("baseline"))
    tuned_q = dataset_mod.assess_quality(generate_corpus("tuned"))
    assert base_q["minority_fraction"] < 0.30
    assert tuned_q["minority_fraction"] >= 0.40
    assert base_q["duplicate_count"] > 0  # injected exact duplicates


# ----------------------------- unit: leakage control -----------------------------


def test_train_test_split_has_no_template_leakage() -> None:
    ds = generate_corpus("tuned")
    deduped, _ = model_mod._dedup(ds.messages)
    train, test = model_mod._split_by_group(deduped)
    train_groups = {m.template_id for m in train}
    test_groups = {m.template_id for m in test}
    assert train_groups and test_groups
    assert train_groups.isdisjoint(test_groups)


def test_dedup_removes_exact_duplicates() -> None:
    ds = generate_corpus("baseline")
    deduped, dups = model_mod._dedup(ds.messages)
    assert dups > 0
    assert len(deduped) == len(ds.messages) - dups


# ----------------------------- unit: analyze (no DB) -----------------------------


def test_analyze_reports_measured_metrics_and_posture() -> None:
    ds = generate_corpus("tuned")
    model, findings, extra = analyze(ds, variant="tuned")
    lr = extra["metrics"]["leaderboard"]["logistic_regression"]
    rf = extra["metrics"]["leaderboard"]["random_forest"]
    # both baselines are evaluated and comparable
    for key in ("accuracy", "precision", "recall", "f1", "roc_auc"):
        assert key in lr and key in rf
    assert extra["metrics"]["posture"]["grade"] in {"A", "B", "C", "D", "F"}
    assert extra["metrics"]["classifier_of_record"] == "logistic_regression"


def test_predictions_are_explainable() -> None:
    ds = generate_corpus("tuned")
    model, _, extra = analyze(ds, variant="tuned")
    preds = extra["predictions"]
    assert preds
    phishy = [p for p in preds if p.label_pred == Label.phishing]
    assert phishy and phishy[0].top_features  # signed feature contributions present


def test_fixtures_load_and_match_generator() -> None:
    from app.phishing import fixtures

    for variant in ("baseline", "tuned"):
        loaded = fixtures.load_fixture_set(variant)
        generated = generate_corpus(variant)
        assert len(loaded.messages) == len(generated.messages)
        assert loaded.variant == variant
        # labels line up with the deterministic generator
        assert [m.label for m in loaded.messages] == [m.label for m in generated.messages]


def test_baseline_imbalance_surfaces_dataset_finding() -> None:
    ds = generate_corpus("baseline")
    _, findings, _ = analyze(ds, variant="baseline")
    types = {f.finding_type.value for f in findings}
    assert "dataset_imbalance" in types


# ----------------------------- awareness (local-only) -----------------------------


def test_awareness_is_local_only_simulation() -> None:
    result = simulate_campaign(template="Urgent invoice approval", scale=1.0)
    assert result["simulation"] is True
    assert "No email was sent" in result["disclaimer"]
    assert result["targets"] >= 1
    assert 0.0 <= result["click_rate"] <= 1.0


# ----------------------------- DB + pipeline -----------------------------


def test_run_scan_persists_run_and_tracks_before_after(db) -> None:
    from app.db.models.phishing import PhishMessageRow, PhishModelVersion, PhishScanRun
    from app.phishing import remediation

    base = run_scan(db, variant="baseline", forward_siem=False)
    tuned = run_scan(db, variant="tuned", forward_siem=False)
    assert base["findings"] >= 1
    assert db.query(PhishScanRun).count() == 2
    assert db.query(PhishMessageRow).filter_by(scan_run_id=base["scan_run_id"]).count() > 0
    assert db.query(PhishModelVersion).count() == 2

    import uuid
    ba = remediation.before_after(db, uuid.UUID(base["scan_run_id"]), uuid.UUID(tuned["scan_run_id"]))
    resolved_types = {r["finding_type"] for r in ba["resolved"]}
    # tuning + balancing resolves the imbalance (and duplicate) dataset findings
    assert "dataset_imbalance" in resolved_types


def test_scan_forwards_predicted_phishing_to_siem(db) -> None:
    summary = run_scan(db, variant="tuned", forward_siem=True)
    assert "siem" in summary
    # predicted-phishing + DMARC-failing mail is ingested as SIEM email events
    assert summary["siem"]["inserted"] > 0
    assert "siem_detection" in summary


# ----------------------------- API + RBAC -----------------------------


def test_api_scan_dashboard_and_models(client, token_factory) -> None:
    from app.db.models.user import Role

    tok = token_factory("phish_analyst", "password-123456", Role.analyst)
    h = {"Authorization": f"Bearer {tok}"}

    r = client.post("/api/v1/phishing/scan", json={"variant": "tuned", "scale": 1.0, "forward_siem": False}, headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["best_model"] in {"logistic_regression", "random_forest"}
    assert set(body["metrics"]) >= {"accuracy", "precision", "recall", "f1"}

    d = client.get("/api/v1/phishing/dashboard", headers=h)
    assert d.status_code == 200 and d.json()["has_data"] is True

    models = client.get("/api/v1/phishing/models", headers=h)
    assert models.status_code == 200 and len(models.json()) >= 1

    run_id = body["scan_run_id"]
    msgs = client.get(f"/api/v1/phishing/runs/{run_id}/messages?predicted=phishing", headers=h)
    assert msgs.status_code == 200


def test_api_viewer_cannot_scan(client, token_factory) -> None:
    from app.db.models.user import Role

    tok = token_factory("phish_viewer", "password-123456", Role.viewer)
    h = {"Authorization": f"Bearer {tok}"}
    r = client.post("/api/v1/phishing/scan", json={"variant": "tuned"}, headers=h)
    assert r.status_code == 403


def test_api_awareness_requires_analyst_and_is_simulated(client, token_factory) -> None:
    from app.db.models.user import Role

    tok = token_factory("phish_analyst2", "password-123456", Role.analyst)
    h = {"Authorization": f"Bearer {tok}"}
    r = client.post("/api/v1/phishing/awareness", json={"template": "IT helpdesk ticket update"}, headers=h)
    assert r.status_code == 200 and r.json()["simulation"] is True
