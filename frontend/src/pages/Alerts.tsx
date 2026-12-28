import { useState } from "react";
import { siem, type AlertRow } from "../api/siem";
import { useApi } from "../lib/useApi";
import { useAuth } from "../auth/AuthProvider";
import { hasRole } from "../lib/roles";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { Badge } from "../components/Badge";
import { Button } from "../components/Button";
import { Spinner } from "../components/Spinner";
import { ErrorState } from "../components/ErrorState";
import { EmptyState } from "../components/EmptyState";
import { SeverityBadge } from "../components/SeverityBadge";
import { isSeverity } from "../lib/severity";
import { formatDateTime } from "../lib/format";

const STATUSES = ["", "new", "triaged", "closed", "false_positive"];

export function Alerts() {
  const { user } = useAuth();
  const canTriage = hasRole(user?.role, "analyst");
  const [status, setStatus] = useState("new");
  const [severity, setSeverity] = useState("");
  const list = useApi(
    () => siem.alerts({ status: status || undefined, severity: severity || undefined, include_false_positives: status === "false_positive", limit: 100 }),
    [status, severity],
  );

  async function setAlertStatus(a: AlertRow, s: string) {
    await siem.updateAlert(a.id, s).catch(() => undefined);
    list.reload();
  }

  return (
    <div>
      <PageHeader title="Alerts" subtitle="Detections raised by the rule engine (FR-012). Triage and manage false positives." />
      <Card>
        <div className="filter-bar">
          <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
            {STATUSES.map((s) => (
              <option key={s} value={s}>{s || "all (excl. FP)"}</option>
            ))}
          </select>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity">
            <option value="">any severity</option>
            {["critical", "high", "medium", "low", "info"].map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
        </div>

        {list.loading && !list.data && <Spinner />}
        {list.error && <ErrorState message={list.error} onRetry={list.reload} />}
        {list.data && list.data.items.length === 0 && (
          <EmptyState title="No alerts" message="No alerts match this filter." />
        )}
        {list.data && list.data.items.length > 0 && (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time</th><th>Severity</th><th>Rule</th><th>ATT&CK</th>
                  <th>Entity</th><th>Status</th>{canTriage && <th>Actions</th>}
                </tr>
              </thead>
              <tbody>
                {list.data.items.map((a) => (
                  <tr key={a.id}>
                    <td data-label="Time">{formatDateTime(a.event_time)}</td>
                    <td data-label="Severity">{isSeverity(a.severity) ? <SeverityBadge severity={a.severity} /> : a.severity}</td>
                    <td data-label="Rule"><code>{a.rule_slug}</code><div className="muted small">{a.title}</div></td>
                    <td data-label="ATT&CK">{a.attack_technique ?? "—"}</td>
                    <td data-label="Entity">{a.source_ip ?? a.user ?? a.host ?? "—"}</td>
                    <td data-label="Status"><Badge tone={a.status === "new" ? "warning" : a.status === "false_positive" ? "neutral" : "info"}>{a.status}</Badge></td>
                    {canTriage && (
                      <td data-label="Actions" className="row-actions">
                        {a.status !== "triaged" && <Button variant="secondary" onClick={() => setAlertStatus(a, "triaged")}>Triage</Button>}
                        {a.status !== "closed" && <Button variant="secondary" onClick={() => setAlertStatus(a, "closed")}>Close</Button>}
                        {a.status !== "false_positive" && <Button variant="ghost" onClick={() => setAlertStatus(a, "false_positive")}>FP</Button>}
                      </td>
                    )}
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
