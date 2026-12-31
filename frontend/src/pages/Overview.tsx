import { api } from "../api/client";
import { siem } from "../api/siem";
import { live } from "../api/live";
import { useApi } from "../lib/useApi";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { StatTile } from "../components/StatTile";
import { Badge } from "../components/Badge";
import { Spinner } from "../components/Spinner";
import { ErrorState } from "../components/ErrorState";
import { EmptyState } from "../components/EmptyState";
import { formatMB, formatPercent } from "../lib/format";

export function Overview() {
  const status = useApi(() => api.platformStatus(), [], 5000);
  const stats = useApi(() => siem.stats(), [], 10000);
  const liveStatus = useApi(() => live.status(), [], 15000);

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
              sub={status.data.resources.cpu_percent >= 90 ? "⚠ overload" : `${status.data.resources.cpu_count} cores`}
              tone={status.data.resources.cpu_percent >= 90 ? "bad" : status.data.resources.cpu_percent >= 75 ? "warn" : "default"}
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

      <Card title="Live telemetry & data provenance">
        {liveStatus.loading && !liveStatus.data && <Spinner />}
        {liveStatus.data && (
          <>
            <div className="tile-grid">
              <StatTile label="Monitoring mode" value={liveStatus.data.mode} tone={liveStatus.data.mode === "live" ? "good" : liveStatus.data.mode === "hybrid" ? "warn" : "default"} />
              <StatTile label="Live events" value={liveStatus.data.live_events} tone={liveStatus.data.live_events ? "good" : "default"} />
              <StatTile label="Synthetic events" value={liveStatus.data.synthetic_events} />
              <StatTile
                label="Collectors connected"
                value={`${liveStatus.data.sources.filter((s) => s.status === "connected").length}/${liveStatus.data.sources.length}`}
                tone={liveStatus.data.sources.some((s) => s.status === "connected") ? "good" : "warn"}
              />
            </div>
            <p className="small">
              {liveStatus.data.sources.map((s) => (
                <Badge key={s.source_type} tone={s.status === "connected" ? "success" : "neutral"}>
                  {s.source_type}: {s.status === "connected"
                    ? `${s.event_count}${s.last_seen ? ` · ${new Date(s.last_seen).toLocaleTimeString()}` : ""}`
                    : "NOT CONNECTED"}
                </Badge>
              ))}
            </p>
            <p className="muted small">LIVE = genuine read-only host telemetry; SYNTHETIC = demo/seeded. Source status and last-collection time are real — never fabricated. Manage mode + sources in Event Explorer.</p>
          </>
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
