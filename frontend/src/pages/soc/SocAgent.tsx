import { useState } from "react";
import { Link } from "react-router-dom";
import { soc, type AgentFinding } from "../../api/soc";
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
import { DataTable, type Column } from "../../components/DataTable";

function verdictTone(v: string): "neutral" | "success" | "warning" | "danger" {
  if (v === "malicious") return "danger";
  if (v === "suspicious") return "warning";
  if (v === "benign") return "success";
  return "neutral";
}

export function SocAgent() {
  const { user } = useAuth();
  const canTriage = hasRole(user?.role, "analyst");
  const [busy, setBusy] = useState(false);

  const gateway = useApi(() => soc.gateway(), []);
  const findings = useApi(() => soc.findings({ limit: 100 }), []);

  async function triageBatch() {
    setBusy(true);
    try {
      await soc.triageBatch(25);
      findings.reload();
    } catch {
      /* surfaced on reload */
    } finally {
      setBusy(false);
    }
  }

  const gw = gateway.data;

  const columns: Column<AgentFinding>[] = [
    {
      key: "verdict", header: "Verdict",
      render: (f) => <Badge tone={verdictTone(f.verdict)}>{f.verdict}</Badge>,
      sortValue: (f) => f.confidence, sortable: true, searchText: (f) => f.verdict,
    },
    { key: "conf", header: "Confidence", render: (f) => <code>{(f.confidence * 100).toFixed(0)}%</code>, sortValue: (f) => f.confidence, sortable: true, searchText: (f) => String(f.confidence) },
    { key: "sev", header: "Severity", render: (f) => <span className="small">{f.suggested_severity}</span>, searchText: (f) => f.suggested_severity },
    { key: "rule", header: "Rule / entity", render: (f) => <span className="small"><code>{String(f.features.rule ?? "")}</code> <span className="muted">{String(f.features.primary_entity ?? "")}</span></span>, searchText: (f) => `${f.features.rule} ${f.features.primary_entity}` },
    { key: "action", header: "Recommended action", render: (f) => <span className="small">{f.recommended_action}</span>, searchText: (f) => f.recommended_action },
    {
      key: "why", header: "Rationale (A4)",
      render: (f) => <span className="small muted" title={f.rationale}>{f.rationale.length > 120 ? `${f.rationale.slice(0, 120)}…` : f.rationale}</span>,
      searchText: (f) => f.rationale,
    },
    {
      key: "inc", header: "Incident",
      render: (f) => (f.incident_id ? <Link to={`/incidents/${f.incident_id}`}>open</Link> : <span className="muted small">—</span>),
      searchText: () => "",
    },
  ];

  const byVerdict = (findings.data ?? []).reduce<Record<string, number>>((acc, f) => {
    acc[f.verdict] = (acc[f.verdict] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <div>
      <PageHeader
        title="SOC Agent (A4)"
        subtitle="SOC Intelligence Analyst — deterministic alert triage (enrich, de-duplicate, suggest severity & next action) with an SVC-LLM rationale. The decision is deterministic; the LLM only writes the explanation."
        actions={
          canTriage ? (
            <Button variant="primary" disabled={busy} onClick={triageBatch}>
              {busy ? "Triaging…" : "Triage new alerts"}
            </Button>
          ) : undefined
        }
      />

      {gateway.loading && !gw && <Spinner />}
      {gateway.error && <ErrorState message={gateway.error} onRetry={gateway.reload} />}

      {gw && (
        <Card title="SVC-LLM gateway">
          <div className="tile-grid">
            <StatTile label="Backend" value={gw.backend} tone={gw.active ? "good" : "default"} />
            <StatTile label="Model" value={gw.model} />
            <StatTile label="Redaction" value={gw.redaction ? "on" : "off"} tone={gw.redaction ? "good" : "bad"} />
            <StatTile label="Findings" value={findings.data?.length ?? 0} />
            <StatTile label="Malicious" value={byVerdict.malicious ?? 0} tone={(byVerdict.malicious ?? 0) ? "bad" : "good"} />
            <StatTile label="Suspicious" value={byVerdict.suspicious ?? 0} tone={(byVerdict.suspicious ?? 0) ? "warn" : "good"} />
          </div>
          <p className="muted small">
            {gw.active ? <Badge tone="info">live LLM</Badge> : <Badge tone="neutral">offline</Badge>} {gw.note}
            {" "}Prompts are redacted (no secrets/PII) before any LLM call.
          </p>
        </Card>
      )}

      <Card title="A4 triage findings">
        <p className="muted small">Each finding pairs a deterministic verdict/confidence with an explainable rationale and a recommended next action. Persisted and auditable.</p>
        {findings.loading && !findings.data && <Spinner />}
        {findings.data && findings.data.length === 0 && (
          <EmptyState
            title="No findings yet"
            message={canTriage ? "Run 'Triage new alerts' to have A4 assess open SIEM alerts." : "No A4 triage findings yet. An analyst can run triage."}
          />
        )}
        {findings.data && findings.data.length > 0 && (
          <DataTable columns={columns} rows={findings.data} rowKey={(f) => f.id} searchPlaceholder="Search findings…" caption="A4 triage findings" />
        )}
      </Card>
    </div>
  );
}
