import { api } from "../api/client";
import { useApi } from "../lib/useApi";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { StatTile } from "../components/StatTile";
import { Spinner } from "../components/Spinner";
import { ErrorState } from "../components/ErrorState";
import { Button } from "../components/Button";
import { formatMB, formatPercent } from "../lib/format";

function Meter({ label, percent, detail }: { label: string; percent: number; detail: string }) {
  const tone = percent > 85 ? "bad" : percent > 70 ? "warn" : "good";
  return (
    <div className="meter">
      <div className="meter-head">
        <span>{label}</span>
        <span className="muted small">{detail}</span>
      </div>
      <div className="meter-track" role="progressbar" aria-valuenow={Math.round(percent)} aria-valuemin={0} aria-valuemax={100} aria-label={label}>
        <div className={`meter-fill tone-${tone}`} style={{ width: `${Math.min(percent, 100)}%` }} />
      </div>
    </div>
  );
}

export function ResourceMonitor() {
  const status = useApi(() => api.platformStatus(), [], 3000);

  return (
    <div>
      <PageHeader
        title="System Resource Monitoring"
        subtitle="Live host CPU, memory and disk against the configured resource budget (NFR-001)."
        actions={
          <Button variant="secondary" onClick={status.reload}>
            Refresh
          </Button>
        }
      />
      <Card title="Live usage">
        {status.loading && !status.data && <Spinner />}
        {status.error && <ErrorState message={status.error} onRetry={status.reload} />}
        {status.data && (
          <>
            <div className="tile-grid">
              <StatTile label="CPU cores" value={status.data.resources.cpu_count} />
              <StatTile label="CPU" value={formatPercent(status.data.resources.cpu_percent)} />
              <StatTile
                label="Load (1m)"
                value={status.data.resources.load_avg_1m?.toFixed(2) ?? "—"}
              />
              <StatTile
                label="Active profile"
                value={status.data.budget.active_profile}
                tone={status.data.budget.within_budget ? "good" : "bad"}
              />
            </div>
            <div className="meters">
              <Meter
                label="Memory"
                percent={status.data.resources.mem_percent}
                detail={`${formatMB(status.data.resources.mem_used_mb)} / ${formatMB(status.data.resources.mem_total_mb)} · budget ${formatMB(status.data.budget.mem_budget_mb)}`}
              />
              <Meter
                label="Disk"
                percent={status.data.resources.disk_percent}
                detail={`${status.data.resources.disk_used_gb} / ${status.data.resources.disk_total_gb} GB · ${status.data.resources.disk_free_gb} GB free`}
              />
            </div>
            {status.data.budget.notes.length > 0 && (
              <ul className="budget-notes">
                {status.data.budget.notes.map((n, i) => (
                  <li key={i}>{n}</li>
                ))}
              </ul>
            )}
          </>
        )}
      </Card>
    </div>
  );
}
