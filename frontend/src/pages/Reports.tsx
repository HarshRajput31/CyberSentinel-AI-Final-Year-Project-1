import { useState } from "react";
import { reports, type Control, type ScorecardItem } from "../api/reports";
import { useApi } from "../lib/useApi";
import { useAuth } from "../auth/AuthProvider";
import { hasRole } from "../lib/roles";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { StatTile } from "../components/StatTile";
import { Button } from "../components/Button";
import { Badge } from "../components/Badge";
import { Spinner } from "../components/Spinner";
import { ErrorState } from "../components/ErrorState";

function statusTone(s: string): "success" | "warning" | "danger" | "neutral" {
  if (s === "pass") return "success";
  if (s === "partial") return "warning";
  if (s === "fail") return "danger";
  return "neutral";
}

function download(filename: string, content: string, type: string) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}

export function Reports() {
  const { user } = useAuth();
  const canGenerate = hasRole(user?.role, "analyst");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const report = useApi(() => reports.validation(), []);
  const r = report.data;

  async function generateAndExport(fmt: "md" | "json") {
    setBusy(true); setMsg(null);
    try {
      const gen = await reports.generate("platform");
      const runId = String(gen.report_run_id);
      const exp = await reports.export(runId, fmt);
      download(exp.filename, exp.content, fmt === "json" ? "application/json" : "text/markdown");
      setMsg(`Generated report ${runId} and downloaded ${exp.filename}.`);
    } catch {
      setMsg("Report generation failed; see the dashboard for details.");
    } finally {
      setBusy(false);
    }
  }

  const mvpColumns = (items: ScorecardItem[]) => (
    <table className="masking-table">
      <thead><tr><th>Target</th><th>Threshold</th><th>Actual</th><th>Met</th></tr></thead>
      <tbody>
        {items.map((i) => (
          <tr key={i.target}>
            <td className="small">{i.target}</td>
            <td className="small muted">{i.threshold}</td>
            <td className="small">{i.actual}</td>
            <td>{i.met ? <Badge tone="success">✓</Badge> : <Badge tone="danger">✗</Badge>}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );

  const controlRows = (controls: Control[]) => (
    <table className="masking-table">
      <thead><tr><th>Control</th><th>Category</th><th>Status</th><th>Evidence</th></tr></thead>
      <tbody>
        {controls.map((c) => (
          <tr key={c.control}>
            <td className="small">{c.control}{c.security ? " 🔒" : ""}</td>
            <td className="small muted">{c.category}</td>
            <td><Badge tone={statusTone(c.status)}>{c.status}</Badge></td>
            <td className="small muted">{c.evidence}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );

  return (
    <div className="print-report">
      <PageHeader
        title="Reports & Validation"
        subtitle="System validation report, MVP scorecard, security posture, ATT&CK coverage and control validation. All data is synthetic; confirmed findings and unresolved issues are separated."
        actions={canGenerate ? (
          <div className="btn-row">
            <Button variant="secondary" disabled={busy} onClick={() => generateAndExport("md")}>
              {busy ? "Generating…" : "Export Markdown"}
            </Button>
            <Button variant="primary" disabled={busy} onClick={() => generateAndExport("json")}>
              {busy ? "Generating…" : "Export JSON"}
            </Button>
            <Button variant="ghost" onClick={() => window.print()}>Print / PDF</Button>
          </div>
        ) : undefined}
      />

      {msg && <Card><p className="small">{msg}</p></Card>}
      {report.loading && !r && <Spinner />}
      {report.error && <ErrorState message={report.error} onRetry={report.reload} />}

      {r && (
        <>
          <Card title="Release readiness">
            <div className="tile-grid">
              <StatTile label="Release" value={r.release.release_status} tone={r.release.release_status === "cleared" ? "good" : "bad"} />
              <StatTile label="MVP targets met" value={`${r.mvp_scorecard.met}/${r.mvp_scorecard.total}`} tone={r.mvp_scorecard.all_met ? "good" : "warn"} />
              <StatTile label="Overall posture" value={`${r.security_posture.overall_posture}`} sub={`Grade ${r.security_posture.grade}`} />
              <StatTile label="Controls pass" value={`${r.validation_matrix.by_status.pass ?? 0}/${r.validation_matrix.total}`} tone="good" />
              <StatTile label="Blockers" value={r.release.blockers.length} tone={r.release.blockers.length ? "bad" : "good"} />
              <StatTile label="Caveats" value={r.release.caveats.length} tone={r.release.caveats.length ? "warn" : "good"} />
            </div>
            <p className="small"><Badge tone="info">synthetic</Badge> {r.executive_summary}</p>
            <p className="muted small">Report {r.report_id} · generated {new Date(r.generated_at).toLocaleString()}. {r.release.note}</p>
          </Card>

          <Card title="MVP scorecard (measured)">{mvpColumns(r.mvp_scorecard.items)}</Card>

          <div className="two-col">
            <Card title="Security posture by lab">
              <table className="masking-table">
                <thead><tr><th>Lab</th><th>Score</th><th>Grade</th></tr></thead>
                <tbody>
                  {Object.entries(r.security_posture.labs).map(([lab, v]) => (
                    <tr key={lab}><td className="small">{lab} · {v.title}</td><td>{v.posture_score ?? "—"}</td><td>{v.posture_grade ?? "—"}</td></tr>
                  ))}
                  <tr><td className="small">L3 · SIEM</td><td>{r.security_posture.siem.score ?? "—"}</td><td>{r.security_posture.siem.grade ?? "—"}</td></tr>
                </tbody>
              </table>
            </Card>
            <Card title="MITRE ATT&CK coverage & severity">
              <div className="tile-grid">
                <StatTile label="Tactics covered" value={r.attack_coverage.tactics_covered.length} />
                <StatTile label="Tactic coverage" value={`${r.attack_coverage.tactic_coverage_pct}%`} />
                <StatTile label="Techniques w/ rules" value={r.attack_coverage.techniques_with_rules} />
                <StatTile label="Enabled rules" value={r.attack_coverage.enabled_rule_count} />
              </div>
              <p className="small">Confirmed-finding severity: {Object.entries(r.severity_classification).map(([k, v]) => <Badge key={k} tone="neutral">{k}: {v}</Badge>)}</p>
            </Card>
          </div>

          <Card title="Security control validation">{controlRows(r.validation_matrix.controls)}</Card>

          {r.remediation_priorities.length > 0 && (
            <Card title="Remediation priorities">
              <table className="masking-table">
                <thead><tr><th>Priority</th><th>Item</th><th>Action</th></tr></thead>
                <tbody>
                  {r.remediation_priorities.map((p, i) => (
                    <tr key={i}><td><Badge tone={p.priority === "Critical" ? "danger" : p.priority === "High" ? "warning" : "neutral"}>{p.priority}</Badge></td><td className="small">{p.item}</td><td className="small muted">{p.action}</td></tr>
                  ))}
                </tbody>
              </table>
            </Card>
          )}
        </>
      )}
    </div>
  );
}
