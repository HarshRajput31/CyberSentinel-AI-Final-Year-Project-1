import { siem, type RuleRow } from "../api/siem";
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
import { DataTable, type Column } from "../components/DataTable";

export function Rules() {
  const { user } = useAuth();
  const canManage = hasRole(user?.role, "admin");
  const list = useApi(() => siem.rules({ limit: 500 }), []);

  async function toggle(r: RuleRow) {
    await siem.toggleRule(r.id, !r.enabled).catch(() => undefined);
    list.reload();
  }

  const columns: Column<RuleRow>[] = [
    { key: "rule_id", header: "Rule", render: (r) => <code>{r.rule_id}</code>, sortValue: (r) => r.rule_id, searchText: (r) => `${r.rule_id} ${r.title}`, sortable: true },
    { key: "title", header: "Title", render: (r) => r.title, searchText: (r) => r.title },
    { key: "severity", header: "Severity", render: (r) => (isSeverity(r.severity) ? <SeverityBadge severity={r.severity} /> : r.severity), sortValue: (r) => r.severity, searchText: (r) => r.severity, sortable: true },
    { key: "technique", header: "ATT&CK", render: (r) => <span className="muted small">{r.attack_tactic ?? ""} {r.attack_technique ?? ""}</span>, searchText: (r) => `${r.attack_tactic} ${r.attack_technique}` },
    { key: "enabled", header: "Enabled", render: (r) => <Badge tone={r.enabled ? "success" : "neutral"}>{r.enabled ? "on" : "off"}</Badge>, sortValue: (r) => String(r.enabled), searchText: (r) => (r.enabled ? "on" : "off"), sortable: true },
    ...(canManage
      ? [{ key: "actions", header: "", render: (r: RuleRow) => <Button variant="secondary" onClick={() => toggle(r)}>{r.enabled ? "Disable" : "Enable"}</Button> } as Column<RuleRow>]
      : []),
  ];

  return (
    <div>
      <PageHeader
        title="Detection Rules"
        subtitle="Sigma-subset rules evaluated against events (FR-012). Full Sigma compatibility is not claimed."
      />
      <Card>
        {list.loading && !list.data && <Spinner />}
        {list.error && <ErrorState message={list.error} onRetry={list.reload} />}
        {list.data && (
          <DataTable
            columns={columns}
            rows={list.data.items}
            rowKey={(r) => r.id}
            searchPlaceholder="Search rules…"
            caption="Detection rules"
          />
        )}
      </Card>
    </div>
  );
}
