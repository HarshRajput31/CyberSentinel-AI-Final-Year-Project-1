import { useMemo, useState } from "react";
import { siem, type EventRow } from "../api/siem";
import { live, type MonitoringMode } from "../api/live";
import { useApi } from "../lib/useApi";
import { useAuth } from "../auth/AuthProvider";
import { hasRole } from "../lib/roles";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { StatTile } from "../components/StatTile";
import { Badge } from "../components/Badge";
import { Button } from "../components/Button";
import { Spinner } from "../components/Spinner";
import { ErrorState } from "../components/ErrorState";
import { EmptyState } from "../components/EmptyState";
import { formatDateTime } from "../lib/format";

const SOURCES = ["windows", "sysmon", "linux_auth", "nginx", "waf", "dns", "firewall", "cloud", "email",
  "appsec", "host_metrics", "host_net", "host_process", "file"];
const CATEGORIES = ["authentication", "process", "network", "web", "dns", "file", "email", "cloud", "firewall", "iam"];
const PAGE = 50;

export function Events() {
  const [q, setQ] = useState("");
  const [source, setSource] = useState("");
  const [category, setCategory] = useState("");
  const [outcome, setOutcome] = useState("");
  const [classification, setClassification] = useState("");
  const [applied, setApplied] = useState({ q: "", source: "", category: "", outcome: "", classification: "" });
  const [offset, setOffset] = useState(0);
  const [expanded, setExpanded] = useState<string | null>(null);

  const params = useMemo(
    () => ({
      q: applied.q || undefined,
      source_type: applied.source || undefined,
      category: applied.category || undefined,
      outcome: applied.outcome || undefined,
      classification: applied.classification || undefined,
      limit: PAGE,
      offset,
    }),
    [applied, offset],
  );

  const result = useApi(() => siem.events(params), [JSON.stringify(params)]);

  function apply() {
    setOffset(0);
    setApplied({ q, source, category, outcome, classification });
  }

  return (
    <div>
      <PageHeader
        title="Event Explorer"
        subtitle="Search normalized events across all ingested sources (FR-011). LIVE = genuine host telemetry; SYNTHETIC = demo/seeded data."
      />
      <MonitoringModeBar />
      <Card>
        <div className="filter-bar">
          <input
            type="search"
            placeholder="Full-text search…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && apply()}
            aria-label="Full-text search"
          />
          <select value={source} onChange={(e) => setSource(e.target.value)} aria-label="Source type">
            <option value="">All sources</option>
            {SOURCES.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
          <select value={category} onChange={(e) => setCategory(e.target.value)} aria-label="Category">
            <option value="">All categories</option>
            {CATEGORIES.map((c) => (
              <option key={c} value={c}>{c}</option>
            ))}
          </select>
          <select value={outcome} onChange={(e) => setOutcome(e.target.value)} aria-label="Outcome">
            <option value="">Any outcome</option>
            <option value="success">success</option>
            <option value="failure">failure</option>
            <option value="unknown">unknown</option>
          </select>
          <select value={classification} onChange={(e) => setClassification(e.target.value)} aria-label="Provenance">
            <option value="">Mode default</option>
            <option value="live">LIVE only</option>
            <option value="synthetic">SYNTHETIC only</option>
          </select>
          <Button onClick={apply}>Search</Button>
        </div>

        {result.loading && !result.data && <Spinner />}
        {result.error && <ErrorState message={result.error} onRetry={result.reload} />}
        {result.data && result.data.items.length === 0 && (
          <EmptyState title="No events match" message="Adjust filters, or generate synthetic data from the admin tools." />
        )}
        {result.data && result.data.items.length > 0 && (
          <>
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Time</th><th>Data</th><th>Source</th><th>Category</th><th>Action</th>
                    <th>Outcome</th><th>Host</th><th>User</th><th>Source IP</th>
                  </tr>
                </thead>
                <tbody>
                  {result.data.items.map((e) => (
                    <EventRowView key={e.id} e={e} open={expanded === e.id} onToggle={() => setExpanded(expanded === e.id ? null : e.id)} />
                  ))}
                </tbody>
              </table>
            </div>
            <div className="pager">
              <span className="muted small">
                {offset + 1}–{Math.min(offset + PAGE, result.data.total)} of {result.data.total}
              </span>
              <div>
                <Button variant="secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
                  Prev
                </Button>{" "}
                <Button variant="secondary" disabled={offset + PAGE >= result.data.total} onClick={() => setOffset(offset + PAGE)}>
                  Next
                </Button>
              </div>
            </div>
          </>
        )}
      </Card>
    </div>
  );
}

function EventRowView({ e, open, onToggle }: { e: EventRow; open: boolean; onToggle: () => void }) {
  return (
    <>
      <tr onClick={onToggle} className="clickable">
        <td data-label="Time">{formatDateTime(e.event_time)}</td>
        <td data-label="Data">
          <Badge tone={e.data_classification === "live" ? "info" : "neutral"}>{e.data_classification}</Badge>
        </td>
        <td data-label="Source"><code>{e.source_type}</code></td>
        <td data-label="Category">{e.category}</td>
        <td data-label="Action">{e.action}</td>
        <td data-label="Outcome">
          <Badge tone={e.outcome === "failure" ? "danger" : e.outcome === "success" ? "success" : "neutral"}>
            {e.outcome}
          </Badge>
        </td>
        <td data-label="Host">{e.host ?? "—"}</td>
        <td data-label="User">{e.user ?? "—"}</td>
        <td data-label="Source IP">{e.source_ip ?? "—"}</td>
      </tr>
      {open && (
        <tr className="detail-row">
          <td colSpan={9}>
            <div className="event-detail">
              <div><strong>Message:</strong> {e.message}</div>
              <div className="muted small">
                provenance: <strong>{e.data_classification}</strong>
                {e.collector ? ` · collector: ${e.collector}` : ""} · ingested: {formatDateTime(e.ingested_at)}
              </div>
              {e.url && <div><strong>URL:</strong> <code>{e.url}</code></div>}
              {e.domain && <div><strong>Domain:</strong> {e.domain}</div>}
              {e.process && <div><strong>Process:</strong> <code>{e.process}</code></div>}
              <div className="muted small">labels: {JSON.stringify(e.labels)}</div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

function MonitoringModeBar() {
  const { user } = useAuth();
  const canSet = hasRole(user?.role, "admin");
  const status = useApi(() => live.status(), []);
  const [busy, setBusy] = useState(false);
  const s = status.data;

  async function change(mode: MonitoringMode) {
    setBusy(true);
    try { await live.setMode(mode); status.reload(); } catch { /* shown on reload */ } finally { setBusy(false); }
  }

  if (!s) return null;
  const connected = s.sources.filter((x) => x.status === "connected");
  return (
    <Card title="Monitoring mode & live sources">
      <div className="tile-grid">
        <StatTile label="Mode" value={s.mode} tone={s.mode === "live" ? "good" : s.mode === "hybrid" ? "warn" : "default"} />
        <StatTile label="Live events" value={s.live_events} tone={s.live_events ? "good" : "default"} />
        <StatTile label="Synthetic events" value={s.synthetic_events} />
        <StatTile label="Live sources connected" value={`${connected.length}/${s.sources.length}`} tone={connected.length ? "good" : "warn"} />
      </div>
      <p className="small">
        {s.sources.map((x) => (
          <Badge key={x.source_type} tone={x.status === "connected" ? "success" : "neutral"}>
            {x.source_type}: {x.status === "connected" ? `${x.event_count}` : "NOT CONNECTED"}
          </Badge>
        ))}
      </p>
      {canSet && (
        <div className="btn-row">
          {(["live", "demo", "hybrid"] as MonitoringMode[]).map((m) => (
            <Button key={m} variant={s.mode === m ? "primary" : "secondary"} disabled={busy} onClick={() => change(m)}>
              {m}
            </Button>
          ))}
        </div>
      )}
      <p className="muted small">LIVE = genuine read-only host telemetry via the collector; SYNTHETIC = demo/seeded data. The platform never serves demo data as live.</p>
    </Card>
  );
}
