import { api, type AuditEntry } from "../api/client";
import { useApi } from "../lib/useApi";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { Spinner } from "../components/Spinner";
import { ErrorState } from "../components/ErrorState";
import { Badge } from "../components/Badge";
import { DataTable, type Column } from "../components/DataTable";
import { Button } from "../components/Button";
import { formatDateTime } from "../lib/format";

const columns: Column<AuditEntry>[] = [
  {
    key: "created_at",
    header: "Time",
    render: (r) => formatDateTime(r.created_at),
    sortValue: (r) => r.created_at,
    searchText: (r) => r.created_at,
    sortable: true,
  },
  {
    key: "actor",
    header: "Actor",
    render: (r) => r.actor_label,
    sortValue: (r) => r.actor_label,
    searchText: (r) => r.actor_label,
    sortable: true,
  },
  {
    key: "action",
    header: "Action",
    render: (r) => <code>{r.action}</code>,
    sortValue: (r) => r.action,
    searchText: (r) => r.action,
    sortable: true,
  },
  {
    key: "outcome",
    header: "Outcome",
    render: (r) => (
      <Badge tone={r.outcome === "success" ? "success" : "danger"}>{r.outcome}</Badge>
    ),
    sortValue: (r) => r.outcome,
    searchText: (r) => r.outcome,
    sortable: true,
  },
  {
    key: "target",
    header: "Target",
    render: (r) => r.target ?? "—",
    searchText: (r) => r.target ?? "",
  },
  {
    key: "source_ip",
    header: "Source IP",
    render: (r) => r.source_ip ?? "—",
    searchText: (r) => r.source_ip ?? "",
  },
];

export function AuditLog() {
  const audit = useApi(() => api.listAudit(200, 0), []);

  return (
    <div>
      <PageHeader
        title="Audit Log"
        subtitle="Every user and system action is recorded (FR-007)."
        actions={
          <Button variant="secondary" onClick={audit.reload}>
            Refresh
          </Button>
        }
      />
      <Card>
        {audit.loading && !audit.data && <Spinner />}
        {audit.error && <ErrorState message={audit.error} onRetry={audit.reload} />}
        {audit.data && (
          <DataTable
            columns={columns}
            rows={audit.data.items}
            rowKey={(r) => r.id}
            searchPlaceholder="Search actions, actors, targets…"
            emptyTitle="No audit entries"
            emptyMessage="Actions you take will appear here."
            caption="Audit log entries"
          />
        )}
      </Card>
    </div>
  );
}
