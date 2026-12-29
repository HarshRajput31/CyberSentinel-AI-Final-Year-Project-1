import { useState } from "react";
import {
  phishing,
  type ModelMetrics,
  type PhishFinding,
  type PhishMessage,
} from "../../api/phishing";
import { useApi } from "../../lib/useApi";
import { useAuth } from "../../auth/AuthProvider";
import { hasRole } from "../../lib/roles";
import { PageHeader } from "../../components/PageHeader";
import { Card } from "../../components/Card";
import { StatTile } from "../../components/StatTile";
import { Button } from "../../components/Button";
import { Badge } from "../../components/Badge";
import { Spinner } from "../../components/Spinner";
import { ErrorState } from "../../components/ErrorState";
import { EmptyState } from "../../components/EmptyState";
import { SeverityBadge } from "../../components/SeverityBadge";
import { isSeverity } from "../../lib/severity";
import { DataTable, type Column } from "../../components/DataTable";

function gradeTone(grade: string): "good" | "warn" | "bad" | "default" {
  if (grade === "A" || grade === "B") return "good";
  if (grade === "C" || grade === "D") return "warn";
  if (grade === "F") return "bad";
  return "default";
}

function pct(n: number | null | undefined): string {
  if (n === null || n === undefined || Number.isNaN(n)) return "—";
  return `${(n * 100).toFixed(1)}%`;
}

export function Phishing() {
  const { user } = useAuth();
  const canScan = hasRole(user?.role, "analyst");
  const [busy, setBusy] = useState<string | null>(null);

  const dash = useApi(() => phishing.dashboard(), []);
  const runId = dash.data?.run?.id ?? null;
  const findings = useApi(() => (runId ? phishing.findings(runId) : Promise.resolve([])), [runId]);
  const flagged = useApi(
    () => (runId ? phishing.messages(runId, { predicted: "phishing", limit: 10 }) : Promise.resolve([])),
    [runId],
  );
  const remediation = useApi(() => phishing.remediation(), [runId]);

  async function runScan(variant: "baseline" | "tuned") {
    setBusy(variant);
    try {
      await phishing.scan(variant, 1.0);
      dash.reload();
      findings.reload();
      flagged.reload();
      remediation.reload();
    } catch {
      /* surfaced via dashboard error state on next load */
    } finally {
      setBusy(null);
    }
  }

  const run = dash.data?.run;
  const m = run?.metrics;
  const board = m?.leaderboard ?? {};
  const quality = m?.dataset_quality;
  const lr = board["logistic_regression"];
  const cm = lr?.confusion_matrix;
  const monitoring = dash.data?.monitoring;

  const findingColumns: Column<PhishFinding>[] = [
    {
      key: "severity", header: "Severity",
      render: (f) => (isSeverity(f.severity) ? <SeverityBadge severity={f.severity} /> : f.severity),
      sortValue: (f) => f.severity, searchText: (f) => f.severity, sortable: true,
    },
    { key: "title", header: "Finding", render: (f) => f.title, searchText: (f) => `${f.title} ${f.target}`, sortable: true, sortValue: (f) => f.title },
    { key: "type", header: "Type", render: (f) => <code className="small">{f.finding_type}</code>, searchText: (f) => f.finding_type },
    { key: "fix", header: "Recommendation", render: (f) => <span className="small">{f.recommendation}</span>, searchText: (f) => f.recommendation },
  ];

  const msgColumns: Column<PhishMessage>[] = [
    { key: "score", header: "Risk", render: (r) => <Badge tone={r.score >= 0.5 ? "danger" : "warning"}>{pct(r.score)}</Badge>, sortValue: (r) => r.score, sortable: true, searchText: (r) => String(r.score) },
    { key: "subject", header: "Subject", render: (r) => <span className="small">{r.subject}</span>, searchText: (r) => r.subject, sortable: true, sortValue: (r) => r.subject },
    { key: "sender", header: "Sender", render: (r) => <code className="small">{r.sender_domain}</code>, searchText: (r) => r.sender },
    {
      key: "auth", header: "Auth",
      render: (r) => <span className="small">{r.dmarc === "fail" ? <Badge tone="danger">dmarc fail</Badge> : <span className="muted">dmarc {r.dmarc}</span>}</span>,
      searchText: (r) => r.dmarc,
    },
    {
      key: "label", header: "Label",
      render: (r) => (r.label_true === r.label_pred ? <Badge tone="success">correct</Badge> : <Badge tone="warning">{r.label_true}→{r.label_pred}</Badge>),
      searchText: (r) => `${r.label_true} ${r.label_pred}`,
    },
    {
      key: "why", header: "Top indicators",
      render: (r) => (
        <span className="small muted">
          {Array.isArray(r.top_features)
            ? r.top_features.slice(0, 3).map((t) => t.feature.replace("tok:", "")).join(", ")
            : ""}
        </span>
      ),
      searchText: () => "",
    },
  ];

  function metricRow(name: string, mm: ModelMetrics | undefined) {
    if (!mm) return null;
    return (
      <tr key={name}>
        <td><code>{name}</code></td>
        <td>{pct(mm.f1)}</td>
        <td>{pct(mm.precision)}</td>
        <td>{pct(mm.recall)}</td>
        <td>{mm.roc_auc === null ? "—" : pct(mm.roc_auc)}</td>
        <td>{pct(mm.false_positive_rate)}</td>
        <td className="muted small">{mm.train_seconds?.toFixed(3)}s</td>
      </tr>
    );
  }

  return (
    <div>
      <PageHeader
        title="L4 · AI Phishing Detection"
        subtitle="A5 · Phishing Detection Analyst — explainable CPU ML over a synthetic, labelled email corpus. Metrics are measured on a held-out, leakage-controlled split. No email is ever sent."
        actions={
          canScan ? (
            <div className="btn-row">
              <Button variant="secondary" disabled={busy !== null} onClick={() => runScan("baseline")}>
                {busy === "baseline" ? "Training…" : "Scan baseline"}
              </Button>
              <Button variant="primary" disabled={busy !== null} onClick={() => runScan("tuned")}>
                {busy === "tuned" ? "Training…" : "Scan tuned"}
              </Button>
            </div>
          ) : undefined
        }
      />

      {dash.loading && !dash.data && <Spinner />}
      {dash.error && <ErrorState message={dash.error} onRetry={dash.reload} />}

      {dash.data && !dash.data.has_data && (
        <Card>
          <EmptyState
            title="No scan yet"
            message={
              canScan
                ? "Train a classifier over the synthetic corpus (baseline or tuned) to populate this dashboard."
                : "No phishing-detection scan has been run yet. An analyst can start one."
            }
          />
        </Card>
      )}

      {run && (
        <>
          <Card title={`Detection posture — ${run.dataset_name} (${run.label})`}>
            <div className="tile-grid">
              <StatTile label="Posture score" value={`${run.posture_score}`} sub={`Grade ${run.posture_grade}`} tone={gradeTone(run.posture_grade)} />
              <StatTile label="F1 (LR)" value={pct(lr?.f1)} tone={(lr?.f1 ?? 0) >= 0.9 ? "good" : "warn"} />
              <StatTile label="Recall" value={pct(lr?.recall)} tone={(lr?.recall ?? 0) >= 0.9 ? "good" : "warn"} />
              <StatTile label="False positives" value={pct(lr?.false_positive_rate)} tone={(lr?.false_positive_rate ?? 0) <= 0.05 ? "good" : "warn"} />
              <StatTile label="Best by F1" value={run.best_model === "logistic_regression" ? "LogReg" : "RForest"} />
              <StatTile label="Findings" value={run.finding_count} tone={run.finding_count ? "warn" : "good"} />
            </div>
            <p className="muted small">{m?.posture?.method}</p>
          </Card>

          <div className="two-col">
            <Card title="Model comparison (held-out split)">
              <table className="masking-table">
                <thead>
                  <tr><th>Model</th><th>F1</th><th>Precision</th><th>Recall</th><th>ROC-AUC</th><th>FPR</th><th>Train</th></tr>
                </thead>
                <tbody>
                  {metricRow("logistic_regression", board["logistic_regression"])}
                  {metricRow("random_forest", board["random_forest"])}
                </tbody>
              </table>
              <p className="muted small">
                Logistic Regression is the classifier of record (every score is explainable). Random Forest
                is a comparison baseline. Measured on synthetic data — not a real-world efficacy claim.
              </p>
            </Card>

            <Card title="Dataset quality & confusion matrix">
              {quality && (
                <div className="tile-grid">
                  <StatTile label="Messages" value={quality.total} />
                  <StatTile label="Phishing" value={quality.phishing} />
                  <StatTile label="Legit" value={quality.legit} />
                  <StatTile label="Minority" value={pct(quality.minority_fraction)} tone={quality.minority_fraction < 0.3 ? "warn" : "good"} />
                </div>
              )}
              {cm && (
                <table className="masking-table">
                  <thead><tr><th></th><th>Pred legit</th><th>Pred phish</th></tr></thead>
                  <tbody>
                    <tr><td><strong>Actual legit</strong></td><td>{cm.tn} (TN)</td><td>{cm.fp} (FP)</td></tr>
                    <tr><td><strong>Actual phish</strong></td><td>{cm.fn} (FN)</td><td>{cm.tp} (TP)</td></tr>
                  </tbody>
                </table>
              )}
              <p className="muted small">Train {run.train_count} · test {run.test_count}. Split by template group (no leakage).</p>
            </Card>
          </div>

          {monitoring?.has_baseline && (
            <Card title="Model performance monitoring">
              <p className="muted small">
                Latest <code>{monitoring.latest}</code> vs previous <code>{monitoring.previous}</code>.
                {monitoring.regressed ? " ⚠ F1 regressed." : " No F1 regression."}
              </p>
              {monitoring.delta && (
                <div className="tile-grid">
                  <StatTile label="Δ F1" value={monitoring.delta.f1 ?? "—"} />
                  <StatTile label="Δ Recall" value={monitoring.delta.recall ?? "—"} />
                  <StatTile label="Δ FPR" value={monitoring.delta.false_positive_rate ?? "—"} />
                </div>
              )}
            </Card>
          )}

          <Card title="Flagged messages (predicted phishing)">
            <p className="muted small">Explainable risk score with the top contributing features. Incident-report view.</p>
            {flagged.loading && !flagged.data && <Spinner />}
            {flagged.data && flagged.data.length === 0 && (
              <EmptyState title="No messages flagged" message="The classifier predicted no phishing in this corpus." />
            )}
            {flagged.data && flagged.data.length > 0 && (
              <DataTable columns={msgColumns} rows={flagged.data} rowKey={(r) => r.id} searchPlaceholder="Search messages…" caption="Predicted-phishing messages" />
            )}
          </Card>

          <Card title="Findings">
            {findings.loading && !findings.data && <Spinner />}
            {findings.data && findings.data.length === 0 && (
              <EmptyState title="No open findings" message="This scan produced no dataset or model findings." />
            )}
            {findings.data && findings.data.length > 0 && (
              <DataTable columns={findingColumns} rows={findings.data} rowKey={(f) => f.id} searchPlaceholder="Search findings…" caption="Phishing lab findings" />
            )}
          </Card>

          <Card title="Remediation status">
            <p className="muted small">Tracked across scans. Resolved items confirm a gap closed between baseline and tuned.</p>
            {remediation.data ? (
              <div className="tile-grid">
                <StatTile label="Open" value={remediation.data.by_status.open ?? 0} tone={(remediation.data.by_status.open ?? 0) ? "warn" : "good"} />
                <StatTile label="In progress" value={remediation.data.by_status.in_progress ?? 0} />
                <StatTile label="Resolved" value={remediation.data.by_status.resolved ?? 0} tone="good" />
              </div>
            ) : (
              <Spinner />
            )}
          </Card>
        </>
      )}
    </div>
  );
}
