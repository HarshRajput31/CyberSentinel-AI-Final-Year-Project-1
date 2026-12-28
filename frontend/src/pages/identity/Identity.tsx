import { useState } from "react";
import { identity, type AdUser, type IdentityFinding } from "../../api/identity";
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

function bandTone(band: string): "neutral" | "warning" | "danger" | "info" {
  if (band === "critical" || band === "high") return "danger";
  if (band === "medium") return "warning";
  return "neutral";
}

export function Identity() {
  const { user } = useAuth();
  const canScan = hasRole(user?.role, "analyst");
  const [busy, setBusy] = useState<string | null>(null);

  const dash = useApi(() => identity.dashboard(), []);
  const runId = dash.data?.run?.id ?? null;
  const findings = useApi(() => (runId ? identity.findings(runId) : Promise.resolve([])), [runId]);
  const users = useApi(() => (runId ? identity.users(runId, true) : Promise.resolve([])), [runId]);
  const remediation = useApi(() => identity.remediation(), [runId]);

  async function runScan(variant: "baseline" | "hardened") {
    setBusy(variant);
    try {
      await identity.scan(variant, 1.0);
      dash.reload();
      findings.reload();
      users.reload();
      remediation.reload();
    } catch {
      /* surfaced via dashboard error state on next load */
    } finally {
      setBusy(null);
    }
  }

  const run = dash.data?.run;
  const m = run?.metrics;
  const auth = m?.authentication;
  const inv = m?.inventory;
  const risk = m?.account_risk ?? [];

  const findingColumns: Column<IdentityFinding>[] = [
    {
      key: "severity", header: "Severity",
      render: (f) => (isSeverity(f.severity) ? <SeverityBadge severity={f.severity} /> : f.severity),
      sortValue: (f) => f.severity, searchText: (f) => f.severity, sortable: true,
    },
    { key: "title", header: "Finding", render: (f) => f.title, searchText: (f) => `${f.title} ${f.target}`, sortable: true, sortValue: (f) => f.title },
    { key: "type", header: "Type", render: (f) => <code className="small">{f.finding_type}</code>, searchText: (f) => f.finding_type },
    { key: "attack", header: "ATT&CK", render: (f) => <span className="muted small">{f.attack_tactic} {f.attack_technique}</span>, searchText: (f) => `${f.attack_tactic} ${f.attack_technique}` },
    { key: "fix", header: "Recommendation", render: (f) => <span className="small">{f.recommendation}</span>, searchText: (f) => f.recommendation },
  ];

  const userColumns: Column<AdUser>[] = [
    { key: "sam", header: "Account", render: (u) => <code>{u.sam}</code>, searchText: (u) => u.sam, sortable: true, sortValue: (u) => u.sam },
    { key: "groups", header: "Privileged groups", render: (u) => <span className="small">{u.groups.join(", ")}</span>, searchText: (u) => u.groups.join(" ") },
    { key: "svc", header: "Service", render: (u) => (u.is_service_account || u.spn ? <Badge tone="info">service</Badge> : ""), searchText: () => "" },
    { key: "risk", header: "Risk", render: (u) => <Badge tone={bandTone(u.risk_band)}>{u.risk_score} · {u.risk_band}</Badge>, sortValue: (u) => u.risk_score, sortable: true, searchText: (u) => u.risk_band },
  ];

  return (
    <div>
      <PageHeader
        title="L1 · Active Directory Security & Defense"
        subtitle="A2 · Identity Security Analyst — defensive analysis of a synthetic AD inventory and prerecorded Windows/Sysmon events. No real directory is contacted."
        actions={
          canScan ? (
            <div className="btn-row">
              <Button variant="secondary" disabled={busy !== null} onClick={() => runScan("baseline")}>
                {busy === "baseline" ? "Scanning…" : "Scan baseline"}
              </Button>
              <Button variant="primary" disabled={busy !== null} onClick={() => runScan("hardened")}>
                {busy === "hardened" ? "Scanning…" : "Scan hardened"}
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
                ? "Run a scan over the synthetic domain (baseline or hardened) to populate this dashboard."
                : "No identity-security scan has been run yet. An analyst can start one."
            }
          />
        </Card>
      )}

      {run && (
        <>
          <Card title={`Identity posture — ${run.domain_name} (${run.label})`}>
            <div className="tile-grid">
              <StatTile label="Posture score" value={`${run.posture_score}`} sub={`Grade ${run.posture_grade}`} tone={gradeTone(run.posture_grade)} />
              <StatTile label="Users" value={inv?.users ?? run.user_count} />
              <StatTile label="Privileged" value={inv?.privileged_users ?? "—"} tone={(inv?.privileged_users ?? 0) > 10 ? "warn" : "default"} />
              <StatTile label="Service accts" value={inv?.service_accounts ?? "—"} />
              <StatTile label="Findings" value={run.finding_count} tone={run.finding_count ? "warn" : "good"} />
            </div>
            <p className="muted small">{m?.posture?.method}</p>
          </Card>

          <div className="two-col">
            <Card title="Authentication activity">
              {auth ? (
                <div className="tile-grid">
                  <StatTile label="Events" value={auth.total_events.toLocaleString()} />
                  <StatTile label="Logon success" value={auth.logon_success} />
                  <StatTile label="Logon failure" value={auth.logon_failure} tone={auth.logon_failure ? "warn" : "good"} />
                  <StatTile label="Lockouts" value={auth.lockouts} tone={auth.lockouts ? "warn" : "good"} />
                  <StatTile label="NTLM" value={auth.ntlm} tone={auth.ntlm ? "warn" : "good"} />
                  <StatTile label="RC4 tickets" value={auth.rc4_tickets} tone={auth.rc4_tickets ? "warn" : "good"} />
                </div>
              ) : (
                <Spinner />
              )}
            </Card>

            <Card title="Highest-risk accounts">
              {risk.length > 0 ? (
                <ul className="recent-list">
                  {risk.slice(0, 6).map((r) => (
                    <li key={r.account}>
                      <Badge tone={bandTone(r.band)}>{r.risk_score}</Badge>
                      <code>{r.account}</code>
                      {r.privileged && <Badge tone="warning">privileged</Badge>}
                      <span className="muted small">{r.factors.join(", ")}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <EmptyState title="No elevated-risk accounts" />
              )}
            </Card>
          </div>

          <Card title="Privileged accounts">
            {users.loading && !users.data && <Spinner />}
            {users.data && users.data.length === 0 && (
              <EmptyState title="No privileged accounts" message="No accounts hold privileged group membership in this snapshot." />
            )}
            {users.data && users.data.length > 0 && (
              <DataTable columns={userColumns} rows={users.data} rowKey={(u) => u.id} searchPlaceholder="Search accounts…" caption="Privileged AD accounts" />
            )}
          </Card>

          <Card title="Findings">
            {findings.loading && !findings.data && <Spinner />}
            {findings.data && findings.data.length === 0 && (
              <EmptyState title="No findings" message="This scan produced no open findings." />
            )}
            {findings.data && findings.data.length > 0 && (
              <DataTable columns={findingColumns} rows={findings.data} rowKey={(f) => f.id} searchPlaceholder="Search findings…" caption="Identity security findings" />
            )}
          </Card>

          <Card title="Remediation status">
            <p className="muted small">Tracked across scans. Resolved items confirm a fix landed before/after hardening.</p>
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
