import { useMemo, useState } from "react";
import { siem, type EventRow } from "../api/siem";
import { useApi } from "../lib/useApi";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { Badge } from "../components/Badge";
import { Button } from "../components/Button";
import { Spinner } from "../components/Spinner";
import { ErrorState } from "../components/ErrorState";
import { EmptyState } from "../components/EmptyState";
import { formatDateTime } from "../lib/format";

const SOURCES = ["windows", "sysmon", "linux_auth", "nginx", "waf", "dns", "firewall", "cloud", "email", "appsec"];
const CATEGORIES = ["authentication", "process", "network", "web", "dns", "file", "email", "cloud", "firewall", "iam"];
const PAGE = 50;

export function Events() {
  const [q, setQ] = useState("");
  const [source, setSource] = useState("");
  const [category, setCategory] = useState("");
  const [outcome, setOutcome] = useState("");
  const [applied, setApplied] = useState({ q: "", source: "", category: "", outcome: "" });
  const [offset, setOffset] = useState(0);
  const [expanded, setExpanded] = useState<string | null>(null);

  const params = useMemo(
    () => ({
      q: applied.q || undefined,
      source_type: applied.source || undefined,
      category: applied.category || undefined,
      outcome: applied.outcome || undefined,
      limit: PAGE,
      offset,
    }),
    [applied, offset],
  );

  const result = useApi(() => siem.events(params), [JSON.stringify(params)]);

  function apply() {
    setOffset(0);
    setApplied({ q, source, category, outcome });
  }

  return (
    <div>
      <PageHeader
        title="Event Explorer"
        subtitle="Search normalized events across all ingested sources (FR-011)."
      />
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
                    <th>Time</th><th>Source</th><th>Category</th><th>Action</th>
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
          <td colSpan={8}>
            <div className="event-detail">
              <div><strong>Message:</strong> {e.message}</div>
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
