import { api } from "../api/client";
import { siem } from "../api/siem";
import { useApi } from "../lib/useApi";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { StatTile } from "../components/StatTile";
import { Spinner } from "../components/Spinner";
import { ErrorState } from "../components/ErrorState";
import { EmptyState } from "../components/EmptyState";
import { formatMB, formatPercent } from "../lib/format";

export function Overview() {
  const status = useApi(() => api.platformStatus(), [], 5000);
  const stats = useApi(() => siem.stats(), [], 10000);

  return (
    <div>
      <PageHeader
        title="Executive Overview"
        subtitle="Platform health at a glance. Security metrics appear once the SIEM and agents come online."
      />

      <Card title="Platform health">
        {status.loading && !status.data && <Spinner />}
        {status.error && <ErrorState message={status.error} onRetry={status.reload} />}
        {status.data && (
          <div className="tile-grid">
            <StatTile
              label="Platform"
              value={status.data.status === "ok" ? "Operational" : "Degraded"}
              tone={status.data.status === "ok" ? "good" : "bad"}
            />
            <StatTile
              label="CPU"
              value={formatPercent(status.data.resources.cpu_percent)}
              sub={`${status.data.resources.cpu_count} cores`}
            />
            <StatTile
              label="Memory"
              value={formatPercent(status.data.resources.mem_percent)}
              sub={`${formatMB(status.data.resources.mem_used_mb)} / ${formatMB(status.data.resources.mem_total_mb)}`}
              tone={status.data.resources.mem_percent > 85 ? "warn" : "default"}
            />
            <StatTile
              label="Disk"
              value={formatPercent(status.data.resources.disk_percent)}
              sub={`${status.data.resources.disk_free_gb} GB free`}
              tone={status.data.resources.disk_percent > 85 ? "warn" : "default"}
            />
            <StatTile
              label="Resource budget"
              value={status.data.budget.within_budget ? "Within" : "Over"}
              tone={status.data.budget.within_budget ? "good" : "bad"}
              sub={`${status.data.budget.active_profile} profile`}
            />
          </div>
        )}
      </Card>

      <div className="two-col">
        <Card title="Security signal">
          {!stats.data && !stats.error && <Spinner />}
          {stats.error && <ErrorState message={stats.error} onRetry={stats.reload} />}
          {stats.data && stats.data.events === 0 && (
            <EmptyState
              title="No security data yet"
              variant="planned"
              message="The SIEM is live but no events are ingested. An admin can generate synthetic logs to populate alerts and incidents."
            />
          )}
          {stats.data && stats.data.events > 0 && (
            <div className="tile-grid">
              <StatTile label="Events" value={stats.data.events.toLocaleString()} />
              <StatTile label="Alerts" value={stats.data.alerts} tone={stats.data.alerts ? "warn" : "default"} />
              <StatTile label="Open incidents" value={stats.data.open_incidents} tone={stats.data.open_incidents ? "bad" : "good"} />
              <StatTile label="Rules" value={stats.data.enabled_rules} />
            </div>
          )}
        </Card>
        <Card title="Laboratories">
          <EmptyState
            title="Labs not yet deployed"
            variant="planned"
            message="The five security labs (L1–L5) are scheduled for later phases. Their telemetry will feed this overview when available."
          />
        </Card>
      </div>
    </div>
  );
}
