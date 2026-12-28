import { useState } from "react";
import { useParams, Link } from "react-router-dom";
import { siem } from "../api/siem";
import { useApi } from "../lib/useApi";
import { useAuth } from "../auth/AuthProvider";
import { hasRole } from "../lib/roles";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { Badge } from "../components/Badge";
import { Button } from "../components/Button";
import { Spinner } from "../components/Spinner";
import { ErrorState } from "../components/ErrorState";
import { SeverityBadge } from "../components/SeverityBadge";
import { isSeverity } from "../lib/severity";
import { formatDateTime } from "../lib/format";

const STATUSES = ["open", "investigating", "contained", "closed"];

export function IncidentDetail() {
  const { incidentId } = useParams<{ incidentId: string }>();
  const { user } = useAuth();
  const canEdit = hasRole(user?.role, "analyst");
  const detail = useApi(() => siem.incident(incidentId!), [incidentId]);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  async function setStatus(status: string) {
    if (!incidentId) return;
    await siem.updateIncident(incidentId, { status }).catch(() => undefined);
    detail.reload();
  }

  async function assignToMe() {
    if (!incidentId || !user) return;
    await siem.updateIncident(incidentId, { assignee_id: user.id }).catch(() => undefined);
    detail.reload();
  }

  async function submitNote() {
    if (!incidentId || !note.trim()) return;
    setBusy(true);
    await siem.addNote(incidentId, note.trim()).catch(() => undefined);
    setNote("");
    setBusy(false);
    detail.reload();
  }

  if (detail.loading && !detail.data) return <div className="centered"><Spinner /></div>;
  if (detail.error) return <ErrorState message={detail.error} onRetry={detail.reload} />;
  if (!detail.data) return null;

  const { incident, alerts, notes, timeline } = detail.data;
  const key = `INC-${String(incident.seq).padStart(6, "0")}`;

  return (
    <div>
      <PageHeader
        title={key}
        subtitle={incident.title}
        actions={<Link to="/incidents" className="btn btn-ghost">← All incidents</Link>}
      />

      <Card title="Overview">
        <div className="incident-meta">
          <div><span className="muted small">Severity</span><div>{isSeverity(incident.severity) ? <SeverityBadge severity={incident.severity} /> : incident.severity}</div></div>
          <div><span className="muted small">Status</span><div><Badge tone={incident.status === "closed" ? "neutral" : "warning"}>{incident.status}</Badge></div></div>
          <div><span className="muted small">Alerts</span><div>{incident.alert_count}</div></div>
          <div><span className="muted small">ATT&CK</span><div>{incident.attack_techniques.join(", ") || "—"}</div></div>
          <div><span className="muted small">First seen</span><div>{incident.first_seen ? formatDateTime(incident.first_seen) : "—"}</div></div>
          <div><span className="muted small">Last seen</span><div>{incident.last_seen ? formatDateTime(incident.last_seen) : "—"}</div></div>
        </div>
        <p className="muted">{incident.summary}</p>
        {canEdit && (
          <div className="row-actions">
            <span className="muted small">Set status:</span>
            {STATUSES.map((s) => (
              <Button key={s} variant={s === incident.status ? "primary" : "secondary"} onClick={() => setStatus(s)}>{s}</Button>
            ))}
            <Button variant="ghost" onClick={assignToMe}>Assign to me</Button>
          </div>
        )}
      </Card>

      <Card title={`Timeline (${timeline.length})`}>
        <ol className="timeline">
          {timeline.map((t) => (
            <li key={t.alert_id}>
              <span className="timeline-time">{formatDateTime(t.time)}</span>
              {isSeverity(t.severity) && <SeverityBadge severity={t.severity} />}
              <code>{t.rule}</code>
              {t.technique && <Badge tone="info">{t.technique}</Badge>}
              <span className="muted small">{t.source_type}</span>
              <div className="timeline-msg">{t.message}</div>
            </li>
          ))}
        </ol>
      </Card>

      <div className="two-col">
        <Card title={`Alerts (${alerts.length})`}>
          <div className="table-scroll">
            <table className="data-table">
              <thead><tr><th>Time</th><th>Sev</th><th>Rule</th><th>Status</th></tr></thead>
              <tbody>
                {alerts.map((a) => (
                  <tr key={a.id}>
                    <td data-label="Time">{formatDateTime(a.event_time)}</td>
                    <td data-label="Sev">{isSeverity(a.severity) ? <SeverityBadge severity={a.severity} /> : a.severity}</td>
                    <td data-label="Rule"><code>{a.rule_slug}</code></td>
                    <td data-label="Status">{a.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card title={`Case notes (${notes.length})`}>
          <ul className="notes-list">
            {notes.map((n) => (
              <li key={n.id}>
                <div className="note-head"><strong>{n.author_label}</strong> <span className="muted small">{formatDateTime(n.created_at)}</span></div>
                <div>{n.body}</div>
              </li>
            ))}
            {notes.length === 0 && <li className="muted small">No notes yet.</li>}
          </ul>
          {canEdit && (
            <div className="note-form">
              <textarea value={note} onChange={(e) => setNote(e.target.value)} placeholder="Add an investigation note…" rows={3} aria-label="Case note" />
              <Button disabled={busy || !note.trim()} onClick={submitNote}>{busy ? "Adding…" : "Add note"}</Button>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
