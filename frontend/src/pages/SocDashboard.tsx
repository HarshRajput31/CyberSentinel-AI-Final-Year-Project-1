import { Link } from "react-router-dom";
import { siem } from "../api/siem";
import { useApi } from "../lib/useApi";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { StatTile } from "../components/StatTile";
import { EmptyState } from "../components/EmptyState";
import { Spinner } from "../components/Spinner";
import { ErrorState } from "../components/ErrorState";
import { SeverityBadge } from "../components/SeverityBadge";
import { SEVERITIES, isSeverity } from "../lib/severity";
import { formatDateTime } from "../lib/format";

export function SocDashboard() {
  const stats = useApi(() => siem.stats(), [], 8000);
  const recent = useApi(() => siem.alerts({ limit: 10 }), [], 8000);

  return (
    <div>
      <PageHeader
        title="Central SOC Dashboard"
        subtitle="Live detection activity from the centralized SIEM (FR-040)."
      />

      <Card title="At a glance">
        {stats.loading && !stats.data && <Spinner />}
        {stats.error && <ErrorState message={stats.error} onRetry={stats.reload} />}
        {stats.data && (
          <div className="tile-grid">
            <StatTile label="Events" value={stats.data.events.toLocaleString()} />
            <StatTile label="Alerts" value={stats.data.alerts.toLocaleString()} tone={stats.data.alerts ? "warn" : "default"} />
            <StatTile label="New alerts" value={stats.data.new_alerts} tone={stats.data.new_alerts ? "warn" : "good"} />
            <StatTile label="Open incidents" value={stats.data.open_incidents} tone={stats.data.open_incidents ? "bad" : "good"} />
            <StatTile label="Enabled rules" value={stats.data.enabled_rules} />
          </div>
        )}
      </Card>

      <div className="two-col">
        <Card title="Alerts by severity">
          {stats.data ? (
            <div className="sev-scale">
              {SEVERITIES.map((s) => (
                <div key={s} className="sev-scale-item">
                  <SeverityBadge severity={s} />
                  <span className="sev-count">{stats.data!.alerts_by_severity[s] ?? 0}</span>
                </div>
              ))}
            </div>
          ) : (
            <Spinner />
          )}
          {stats.data && stats.data.events === 0 && (
            <EmptyState title="No events yet" message="Ingest synthetic logs (admin → generate) to populate the SIEM." />
          )}
        </Card>

        <Card title="Recent alerts" actions={<Link to="/alerts" className="btn btn-ghost">View all</Link>}>
          {recent.loading && !recent.data && <Spinner />}
          {recent.data && recent.data.items.length === 0 && (
            <EmptyState title="No alerts" message="Alerts raised by the rule engine appear here." />
          )}
          {recent.data && recent.data.items.length > 0 && (
            <ul className="recent-list">
              {recent.data.items.map((a) => (
                <li key={a.id}>
                  {isSeverity(a.severity) && <SeverityBadge severity={a.severity} />}
                  <code>{a.rule_slug}</code>
                  <span className="muted small">{a.source_ip ?? a.user ?? a.host ?? ""}</span>
                  <span className="muted small recent-time">{formatDateTime(a.event_time)}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </div>
  );
}
