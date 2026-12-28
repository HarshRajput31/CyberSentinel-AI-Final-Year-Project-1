import { useState } from "react";
import { websec, type WebFinding } from "../../api/websec";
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

export function WebSecurity() {
  const { user } = useAuth();
  const canScan = hasRole(user?.role, "analyst");
  const [busy, setBusy] = useState<string | null>(null);

  const dash = useApi(() => websec.dashboard(), []);
  const runId = dash.data?.run?.id ?? null;
  const findings = useApi(() => (runId ? websec.findings(runId) : Promise.resolve([])), [runId]);
  const masking = useApi(() => (runId ? websec.masking(runId) : Promise.resolve([])), [runId]);
  const remediation = useApi(() => websec.remediation(), [runId]);

  async function runScan(variant: "baseline" | "remediated") {
    setBusy(variant);
    try {
      await websec.scan(variant, 1.0);
      dash.reload();
      findings.reload();
      masking.reload();
      remediation.reload();
    } catch {
      /* surfaced via dashboard error state on next load */
    } finally {
      setBusy(null);
    }
  }

  const run = dash.data?.run;
  const m = run?.metrics;
  const waf = m?.waf;
  const errors = m?.errors;

  const findingColumns: Column<WebFinding>[] = [
    {
      key: "severity",
      header: "Severity",
      render: (f) => (isSeverity(f.severity) ? <SeverityBadge severity={f.severity} /> : f.severity),
      sortValue: (f) => f.severity,
      searchText: (f) => f.severity,
      sortable: true,
    },
    { key: "title", header: "Finding", render: (f) => f.title, searchText: (f) => `${f.title} ${f.target}`, sortable: true, sortValue: (f) => f.title },
    { key: "type", header: "Type", render: (f) => <code className="small">{f.finding_type}</code>, searchText: (f) => f.finding_type },
    { key: "owasp", header: "OWASP", render: (f) => <span className="muted small">{f.owasp}</span>, searchText: (f) => f.owasp },
    { key: "fix", header: "Recommendation", render: (f) => <span className="small">{f.recommendation}</span>, searchText: (f) => f.recommendation },
  ];

  return (
    <div>
      <PageHeader
        title="L2 · Web Application Security & WAF Defense"
        subtitle="A3 · Application Security Analyst — defensive analysis of synthetic HTTP traffic. No external targets are contacted."
        actions={
          canScan ? (
            <div className="btn-row">
              <Button variant="secondary" disabled={busy !== null} onClick={() => runScan("baseline")}>
                {busy === "baseline" ? "Scanning…" : "Scan baseline"}
              </Button>
              <Button variant="primary" disabled={busy !== null} onClick={() => runScan("remediated")}>
                {busy === "remediated" ? "Scanning…" : "Scan remediated"}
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
                ? "Run a scan over the synthetic application (baseline or remediated) to populate this dashboard."
                : "No web-security scan has been run yet. An analyst can start one."
            }
          />
        </Card>
      )}

      {run && (
        <>
          <Card title={`Application security posture — ${run.profile_name} (${run.label})`}>
            <div className="tile-grid">
              <StatTile label="Posture score" value={`${run.posture_score}`} sub={`Grade ${run.posture_grade}`} tone={gradeTone(run.posture_grade)} />
              <StatTile label="Security headers" value={m?.headers ? `${m.headers.grade}` : "—"} sub={m?.headers ? `${m.headers.score}/100` : undefined} tone={gradeTone(m?.headers?.grade ?? "")} />
              <StatTile label="TLS config" value={m?.tls ? `${m.tls.grade}` : "—"} sub={m?.tls ? `${m.tls.score}/100` : undefined} tone={gradeTone(m?.tls?.grade ?? "")} />
              <StatTile label="PII masking" value={m?.masking_pass_rate !== undefined ? `${m.masking_pass_rate}%` : "—"} tone={(m?.masking_pass_rate ?? 0) >= 100 ? "good" : "bad"} />
              <StatTile label="Findings" value={run.finding_count} tone={run.finding_count ? "warn" : "good"} />
            </div>
            <p className="muted small">{m?.posture?.method}</p>
          </Card>

          <div className="two-col">
            <Card title="HTTP activity">
              {errors ? (
                <div className="tile-grid">
                  <StatTile label="Requests" value={errors.total_requests.toLocaleString()} />
                  <StatTile label="Endpoints" value={run.endpoint_count} />
                  <StatTile label="4xx" value={errors.count_4xx} tone={errors.count_4xx ? "warn" : "good"} />
                  <StatTile label="5xx" value={errors.count_5xx} tone={errors.count_5xx ? "bad" : "good"} />
                  <StatTile label="Error rate" value={`${errors.error_rate_pct}%`} tone={errors.error_rate_pct > 10 ? "warn" : "default"} />
                </div>
              ) : (
                <Spinner />
              )}
            </Card>

            <Card title="WAF decisions">
              {waf ? (
                <>
                  <div className="tile-grid">
                    <StatTile label="Decisions" value={waf.total_decisions.toLocaleString()} />
                    <StatTile label="Block rate" value={`${waf.block_rate_pct}%`} />
                    <StatTile label="Recall" value={waf.effectiveness.recall ?? "—"} />
                    <StatTile label="Precision" value={waf.effectiveness.precision ?? "—"} />
                    <StatTile label="FP rate" value={waf.effectiveness.false_positive_rate ?? "—"} />
                  </div>
                  <p className="muted small">{waf.note}</p>
                </>
              ) : (
                <Spinner />
              )}
            </Card>
          </div>

          <Card title="PII masking validation">
            <p className="muted small">Predefined defensive test cases over synthetic identities.</p>
            {masking.data && masking.data.length > 0 ? (
              <table className="masking-table">
                <thead>
                  <tr>
                    <th>Case</th>
                    <th>Field</th>
                    <th>Leaked</th>
                    <th>Result</th>
                  </tr>
                </thead>
                <tbody>
                  {masking.data.map((r) => (
                    <tr key={r.id}>
                      <td><code className="small">{r.case_id}</code></td>
                      <td>{r.field}</td>
                      <td>{r.leaked ? "yes" : "no"}</td>
                      <td>
                        <Badge tone={r.passed ? "success" : "danger"}>{r.passed ? "pass" : "fail"}</Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <Spinner />
            )}
          </Card>

          <Card title="Findings">
            {findings.loading && !findings.data && <Spinner />}
            {findings.data && findings.data.length === 0 && (
              <EmptyState title="No findings" message="This scan produced no open findings." />
            )}
            {findings.data && findings.data.length > 0 && (
              <DataTable
                columns={findingColumns}
                rows={findings.data}
                rowKey={(f) => f.id}
                searchPlaceholder="Search findings…"
                caption="Web security findings"
              />
            )}
          </Card>

          <Card title="Remediation status">
            <p className="muted small">Tracked across scans. Resolved items confirm a fix landed before/after remediation.</p>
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
