import { useState } from "react";
import { Link } from "react-router-dom";
import { agents, type SweepSummary } from "../api/agents";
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
import { EmptyState } from "../components/EmptyState";

function verdictTone(v: string): "neutral" | "success" | "warning" | "danger" {
  if (v === "malicious") return "danger";
  if (v === "suspicious") return "warning";
  if (v === "benign") return "success";
  return "neutral";
}

const AGENT_LABEL: Record<string, string> = {
  A1: "Commander", A2: "Identity (L1)", A3: "Web/WAF (L2)", A4: "SOC (L3)", A5: "Phishing (L4)", A6: "Malware (L5)",
};

export function Commander() {
  const { user } = useAuth();
  const canRun = hasRole(user?.role, "analyst");
  const [busy, setBusy] = useState(false);
  const [sweep, setSweep] = useState<SweepSummary | null>(null);

  const roster = useApi(() => agents.roster(), []);

  async function runSweep() {
    setBusy(true);
    try {
      setSweep(await agents.sweep());
    } catch {
      /* surfaced below */
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <PageHeader
        title="AI Commander (A1)"
        subtitle="CyberSentinel Commander orchestrates the six specialist agents (A2–A6), aggregates their evidence-backed findings, and correlates them across laboratories. Each agent pairs a deterministic analyzer with the SVC-LLM reasoning layer."
        actions={canRun ? (
          <Button variant="primary" disabled={busy} onClick={runSweep}>
            {busy ? "Orchestrating…" : "Run cross-lab sweep"}
          </Button>
        ) : undefined}
      />

      {roster.loading && !roster.data && <Spinner />}
      {roster.error && <ErrorState message={roster.error} onRetry={roster.reload} />}

      {roster.data && (
        <Card title="Agent roster">
          <table className="masking-table">
            <thead><tr><th>ID</th><th>Agent</th><th>Domain</th><th>Status</th></tr></thead>
            <tbody>
              {roster.data.map((a) => (
                <tr key={a.agent_id}>
                  <td><code>{a.agent_id}</code></td>
                  <td className="small">{a.name}</td>
                  <td className="small muted">{a.domain}</td>
                  <td>{a.agent_id === "A4"
                    ? <Link to="/soc-agent"><Badge tone="success">live</Badge></Link>
                    : <Badge tone="success">{a.status}</Badge>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted small">All agents operate defensively over synthetic data through approved analytical interfaces only.</p>
        </Card>
      )}

      {sweep && (
        <>
          <Card title="Cross-lab sweep result">
            <div className="tile-grid">
              <StatTile label="Agents dispatched" value={sweep.agents_dispatched.length} />
              <StatTile label="Findings" value={sweep.finding_count} />
              <StatTile label="Malicious" value={sweep.by_verdict.malicious ?? 0} tone={(sweep.by_verdict.malicious ?? 0) ? "bad" : "good"} />
              <StatTile label="Suspicious" value={sweep.by_verdict.suspicious ?? 0} tone={(sweep.by_verdict.suspicious ?? 0) ? "warn" : "good"} />
              <StatTile label="Cross-lab correlations" value={sweep.correlation_count} tone={sweep.correlation_count ? "warn" : "default"} />
              <StatTile label="Agent errors" value={sweep.errors.length} tone={sweep.errors.length ? "bad" : "good"} />
            </div>
            <p className="small">{sweep.summary}</p>
            <p className="small">
              Per agent: {sweep.per_agent.map((p) => (
                <Badge key={p.agent_id} tone={p.ok ? "neutral" : "danger"}>
                  {AGENT_LABEL[p.agent_id] ?? p.agent_id}: {p.findings}{p.timed_out ? " ⏱" : ""}
                </Badge>
              ))}
            </p>
          </Card>

          <Card title="Cross-laboratory correlations">
            {sweep.correlations.length === 0 && <EmptyState title="No cross-lab correlations" message="No entity or technique was shared across two or more agents in this sweep." />}
            {sweep.correlations.length > 0 && (
              <table className="masking-table">
                <thead><tr><th>Shared entity / technique</th><th>Agents</th><th>Findings</th></tr></thead>
                <tbody>
                  {sweep.correlations.map((c) => (
                    <tr key={c.entity}>
                      <td><code className="small">{c.entity}</code></td>
                      <td className="small">{c.agents.map((a) => <Badge key={a} tone="info">{a}</Badge>)}</td>
                      <td>{c.finding_count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>

          <Card title="Top findings (ranked)">
            <table className="masking-table">
              <thead><tr><th>Agent</th><th>Verdict</th><th>Conf.</th><th>Severity</th><th>Item</th><th>Action</th></tr></thead>
              <tbody>
                {sweep.top_findings.map((f, i) => (
                  <tr key={i}>
                    <td><code>{String(f.agent)}</code></td>
                    <td><Badge tone={verdictTone(String(f.verdict))}>{String(f.verdict)}</Badge></td>
                    <td>{((Number(f.confidence)) * 100).toFixed(0)}%</td>
                    <td className="small">{String(f.severity)}</td>
                    <td className="small muted">{String(f.item_type)}</td>
                    <td className="small">{String(f.recommended_action)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
        </>
      )}

      {!sweep && roster.data && (
        <Card>
          <EmptyState
            title="No sweep run yet"
            message={canRun ? "Run a cross-lab sweep to have A1 orchestrate A2–A6 and correlate their findings." : "An analyst can run a cross-lab sweep."}
          />
        </Card>
      )}
    </div>
  );
}
