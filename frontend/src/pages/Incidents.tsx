import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { siem } from "../api/siem";
import { useApi } from "../lib/useApi";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { Badge } from "../components/Badge";
import { Spinner } from "../components/Spinner";
import { ErrorState } from "../components/ErrorState";
import { EmptyState } from "../components/EmptyState";
import { SeverityBadge } from "../components/SeverityBadge";
import { isSeverity } from "../lib/severity";
import { formatDateTime } from "../lib/format";

export function Incidents() {
  const navigate = useNavigate();
  const [status, setStatus] = useState("");
  const list = useApi(() => siem.incidents({ status: status || undefined, limit: 100 }), [status]);

  return (
    <div>
      <PageHeader title="Incident Management" subtitle="Correlated incidents grouped from alerts (FR-013)." />
      <Card>
        <div className="filter-bar">
          <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
            <option value="">all statuses</option>
            {["open", "investigating", "contained", "closed"].map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
        </div>
        {list.loading && !list.data && <Spinner />}
        {list.error && <ErrorState message={list.error} onRetry={list.reload} />}
        {list.data && list.data.items.length === 0 && (
          <EmptyState title="No incidents" message="Correlation produces incidents from grouped alerts. Generate data or lower the status filter." />
        )}
        {list.data && list.data.items.length > 0 && (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr><th>ID</th><th>Severity</th><th>Title</th><th>Alerts</th><th>ATT&CK</th><th>Status</th><th>Opened</th></tr>
              </thead>
              <tbody>
                {list.data.items.map((i) => (
                  <tr key={i.id} className="clickable" onClick={() => navigate(`/incidents/${i.id}`)}>
                    <td data-label="ID"><code>INC-{String(i.seq).padStart(6, "0")}</code></td>
                    <td data-label="Severity">{isSeverity(i.severity) ? <SeverityBadge severity={i.severity} /> : i.severity}</td>
                    <td data-label="Title">{i.title}</td>
                    <td data-label="Alerts">{i.alert_count}</td>
                    <td data-label="ATT&CK">{i.attack_techniques.join(", ") || "—"}</td>
                    <td data-label="Status"><Badge tone={i.status === "closed" ? "neutral" : "warning"}>{i.status}</Badge></td>
                    <td data-label="Opened">{formatDateTime(i.opened_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
