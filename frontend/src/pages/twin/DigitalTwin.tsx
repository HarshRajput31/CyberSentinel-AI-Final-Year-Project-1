import { useState } from "react";
import { Link } from "react-router-dom";
import { twin, type ReplaySummary, type TwinScenario } from "../../api/twin";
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

export function DigitalTwin() {
  const { user } = useAuth();
  const isAdmin = hasRole(user?.role, "admin");
  const [busy, setBusy] = useState<string | null>(null);
  const [lastReplay, setLastReplay] = useState<ReplaySummary | null>(null);

  const overview = useApi(() => twin.overview(), []);
  const graph = useApi(() => twin.graph(), []);
  const scenarios = useApi(() => twin.scenarios(), []);
  const runs = useApi(() => twin.scenarioRuns(10), []);

  const ov = overview.data;

  async function seed() {
    setBusy("seed");
    try { await twin.seed(); overview.reload(); graph.reload(); } catch { /* shown on reload */ } finally { setBusy(null); }
  }
  async function replay(s: TwinScenario, mode: "events" | "full") {
    setBusy(`${s.scenario_id}:${mode}`);
    try {
      const r = await twin.replay(s.scenario_id, mode);
      setLastReplay(r);
      runs.reload();
      overview.reload();
    } catch { /* shown on reload */ } finally { setBusy(null); }
  }
  async function reset() {
    setBusy("reset");
    try { await twin.reset(); setLastReplay(null); runs.reload(); overview.reload(); } catch { /* */ } finally { setBusy(null); }
  }

  return (
    <div>
      <PageHeader
        title="Enterprise Digital Twin"
        subtitle="CyberSentinel Enterprise — a fully synthetic organisation on the reserved domain cybersentinel.test. Drives deterministic, replayable incident scenarios that correlate telemetry from all five labs. No real company data is ever used."
        actions={
          isAdmin ? (
            <div className="btn-row">
              {ov && !ov.seeded && (
                <Button variant="primary" disabled={busy !== null} onClick={seed}>
                  {busy === "seed" ? "Seeding…" : "Seed twin"}
                </Button>
              )}
              <Button variant="secondary" disabled={busy !== null} onClick={reset}>
                {busy === "reset" ? "Resetting…" : "Reset scenarios"}
              </Button>
            </div>
          ) : undefined
        }
      />

      <Card>
        <p className="small"><Badge tone="info">synthetic</Badge> Every entity and event below is fictional. The domain cybersentinel.test (RFC-6761 reserved) never resolves; IPs use RFC-5737 documentation ranges.</p>
      </Card>

      {overview.loading && !ov && <Spinner />}
      {overview.error && <ErrorState message={overview.error} onRetry={overview.reload} />}

      {ov && (
        <Card title={`${ov.name} — ${ov.domain}`}>
          <div className="tile-grid">
            <StatTile label="Employees" value={ov.counts.employees} />
            <StatTile label="Assets" value={ov.counts.assets} />
            <StatTile label="Departments" value={ov.departments.length} />
            <StatTile label="Graph nodes" value={graph.data?.node_count ?? "…"} />
            <StatTile label="Graph edges" value={graph.data?.edge_count ?? "…"} />
            <StatTile label="Scenario replays" value={ov.scenario_runs} />
          </div>
          <p className="muted small">
            Assets by classification: {Object.entries(ov.assets_by_classification).map(([k, v]) => `${k} ${v}`).join(" · ")}
          </p>
        </Card>
      )}

      {lastReplay && (
        <Card title="Latest scenario replay — unified incident">
          <div className="tile-grid">
            <StatTile label="Events injected" value={lastReplay.events_injected} />
            <StatTile label="Alerts" value={lastReplay.alerts} tone="warn" />
            <StatTile label="Incidents" value={lastReplay.incidents} tone={lastReplay.incidents === 1 ? "good" : "warn"} />
            <StatTile label="Sources correlated" value={lastReplay.sources.length} tone="good" />
          </div>
          <p className="small">
            Correlated sources: {lastReplay.sources.map((s) => <Badge key={s} tone="neutral">{s}</Badge>)}
          </p>
          {lastReplay.primary_incident_id && (
            <p className="small">
              → <Link to={`/incidents/${lastReplay.primary_incident_id}`}>Open the unified incident</Link> spanning
              email, identity, web, file and SIEM events.
            </p>
          )}
        </Card>
      )}

      <Card title="Prerecorded incident scenarios">
        <p className="muted small">Deterministic replays of synthetic telemetry across all five labs. Replaying injects events through the SIEM pipeline and correlates them into one incident. Never a live attack.</p>
        {scenarios.loading && !scenarios.data && <Spinner />}
        {scenarios.data && scenarios.data.length === 0 && <EmptyState title="No scenarios" message="No scenarios are defined." />}
        {scenarios.data && scenarios.data.map((s) => (
          <div key={s.scenario_id} className="two-col" style={{ borderTop: "1px solid var(--border)", paddingTop: "0.75rem", marginTop: "0.75rem" }}>
            <div>
              <strong>{s.name}</strong> <code className="small">{s.scenario_id}</code>
              <p className="small muted">{s.description}</p>
              <p className="small">
                Sources: {s.source_types.map((t) => <Badge key={t} tone="neutral">{t}</Badge>)}
                {" "}· ATT&CK: {s.attack_techniques.join(", ")}
              </p>
            </div>
            {isAdmin && (
              <div className="btn-row">
                <Button variant="secondary" disabled={busy !== null} onClick={() => replay(s, "events")}>
                  {busy === `${s.scenario_id}:events` ? "Replaying…" : "Replay"}
                </Button>
                <Button variant="primary" disabled={busy !== null} onClick={() => replay(s, "full")}>
                  {busy === `${s.scenario_id}:full` ? "Running…" : "Replay + lab scans"}
                </Button>
              </div>
            )}
          </div>
        ))}
      </Card>

      <Card title="Scenario replay history">
        {runs.data && runs.data.length === 0 && <EmptyState title="No replays yet" message="Replay a scenario to see its history and the unified incident it produced." />}
        {runs.data && runs.data.length > 0 && (
          <table className="masking-table">
            <thead><tr><th>Scenario</th><th>Mode</th><th>Events</th><th>Alerts</th><th>Incidents</th><th>When</th></tr></thead>
            <tbody>
              {runs.data.map((r) => (
                <tr key={r.id}>
                  <td className="small">{r.scenario_name}</td>
                  <td><Badge tone={r.mode === "full" ? "info" : "neutral"}>{r.mode}</Badge></td>
                  <td>{r.event_count}</td>
                  <td>{r.alert_count}</td>
                  <td>{r.primary_incident_id ? <Link to={`/incidents/${r.primary_incident_id}`}>{r.incident_count}</Link> : r.incident_count}</td>
                  <td className="small muted">{new Date(r.created_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}
