import { twin, type TwinAsset, type TwinEmployee, type TwinPolicy } from "../api/twin";
import { useApi } from "../lib/useApi";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { StatTile } from "../components/StatTile";
import { Badge } from "../components/Badge";
import { Spinner } from "../components/Spinner";
import { ErrorState } from "../components/ErrorState";
import { EmptyState } from "../components/EmptyState";
import { DataTable, type Column } from "../components/DataTable";

function classTone(c: string): "neutral" | "warning" | "danger" | "info" {
  if (c === "crown_jewel") return "danger";
  if (c === "high") return "warning";
  if (c === "medium") return "info";
  return "neutral";
}

export function Assets() {
  const overview = useApi(() => twin.overview(), []);
  const assets = useApi(() => twin.assets({ limit: 400 }), []);
  const employees = useApi(() => twin.employees({ limit: 200 }), []);
  const policies = useApi(() => twin.policies(), []);

  const ov = overview.data;

  const assetColumns: Column<TwinAsset>[] = [
    { key: "name", header: "Asset", render: (a) => <code className="small">{a.name}</code>, searchText: (a) => a.name, sortable: true, sortValue: (a) => a.name },
    { key: "type", header: "Type", render: (a) => <span className="small">{a.asset_type}</span>, searchText: (a) => a.asset_type, sortable: true, sortValue: (a) => a.asset_type },
    { key: "class", header: "Classification", render: (a) => <Badge tone={classTone(a.classification)}>{a.classification}</Badge>, searchText: (a) => a.classification, sortable: true, sortValue: (a) => a.classification },
    { key: "segment", header: "Segment", render: (a) => <span className="small muted">{a.segment}</span>, searchText: (a) => a.segment },
    { key: "ip", header: "IP", render: (a) => <span className="small muted">{a.ip ?? "—"}</span>, searchText: (a) => a.ip ?? "" },
    { key: "svc", header: "OS / Service", render: (a) => <span className="small">{a.os_or_service}</span>, searchText: (a) => a.os_or_service },
  ];

  const empColumns: Column<TwinEmployee>[] = [
    { key: "emp", header: "ID", render: (e) => <code className="small">{e.emp_id}</code>, searchText: (e) => e.emp_id, sortable: true, sortValue: (e) => e.emp_id },
    { key: "email", header: "Email", render: (e) => <span className="small">{e.email}</span>, searchText: (e) => `${e.email} ${e.username}`, sortable: true, sortValue: (e) => e.email },
    { key: "dept", header: "Department", render: (e) => <span className="small">{e.department}</span>, searchText: (e) => e.department, sortable: true, sortValue: (e) => e.department },
    { key: "title", header: "Title", render: (e) => <span className="small muted">{e.title}</span>, searchText: (e) => e.title },
    { key: "ws", header: "Workstation", render: (e) => <code className="small">{e.workstation}</code>, searchText: (e) => e.workstation },
    { key: "priv", header: "Privileged", render: (e) => (e.is_privileged ? <Badge tone="warning">privileged</Badge> : <span className="muted small">—</span>), searchText: () => "" },
  ];

  const polColumns: Column<TwinPolicy>[] = [
    { key: "id", header: "Policy", render: (p) => <code className="small">{p.policy_id}</code>, searchText: (p) => p.policy_id },
    { key: "name", header: "Name", render: (p) => p.name, searchText: (p) => p.name, sortable: true, sortValue: (p) => p.name },
    { key: "cat", header: "Category", render: (p) => <Badge tone="info">{p.category}</Badge>, searchText: (p) => p.category },
    { key: "stmt", header: "Statement", render: (p) => <span className="small muted">{p.statement}</span>, searchText: (p) => p.statement },
  ];

  return (
    <div>
      <PageHeader
        title="Asset Inventory"
        subtitle="Users, hosts, services and network segments of the synthetic enterprise (SVC-TWIN). All data is fictional — CyberSentinel Enterprise on cybersentinel.test."
      />

      {overview.loading && !ov && <Spinner />}
      {overview.error && <ErrorState message={overview.error} onRetry={overview.reload} />}

      {ov && !ov.seeded && (
        <Card>
          <EmptyState
            title="Twin not seeded"
            message="The digital-twin catalog has not been seeded yet. An admin can seed it from the Digital Twin page."
          />
        </Card>
      )}

      {ov && ov.seeded && (
        <>
          <Card title={`${ov.name} — ${ov.domain}`}>
            <div className="tile-grid">
              <StatTile label="Employees" value={ov.counts.employees} />
              <StatTile label="Assets" value={ov.counts.assets} />
              <StatTile label="Admin accounts" value={ov.counts.admins} tone="warn" />
              <StatTile label="Policies" value={ov.counts.policies} />
              <StatTile label="Crown jewels" value={ov.assets_by_classification.crown_jewel ?? 0} tone="bad" />
              <StatTile label="Departments" value={ov.departments.length} />
            </div>
            <p className="muted small">All identifiers, identities and events are synthetic; the reserved domain cybersentinel.test never resolves.</p>
          </Card>

          <Card title="Assets">
            {assets.data && assets.data.length > 0 ? (
              <DataTable columns={assetColumns} rows={assets.data} rowKey={(a) => a.asset_id} searchPlaceholder="Search assets…" caption="Enterprise assets" />
            ) : <Spinner />}
          </Card>

          <Card title="Employees">
            {employees.data && employees.data.length > 0 ? (
              <DataTable columns={empColumns} rows={employees.data} rowKey={(e) => e.emp_id} searchPlaceholder="Search employees…" caption="Enterprise employees" />
            ) : <Spinner />}
          </Card>

          <Card title="Security policies">
            {policies.data && policies.data.length > 0 ? (
              <DataTable columns={polColumns} rows={policies.data} rowKey={(p) => p.policy_id} searchPlaceholder="Search policies…" caption="Security policies" />
            ) : <Spinner />}
          </Card>
        </>
      )}
    </div>
  );
}
