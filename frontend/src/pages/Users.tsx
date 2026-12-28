import { useState } from "react";
import { api, type Role, type UserOut } from "../api/client";
import { useApi } from "../lib/useApi";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/Card";
import { Spinner } from "../components/Spinner";
import { ErrorState } from "../components/ErrorState";
import { Badge } from "../components/Badge";
import { Button } from "../components/Button";
import { DataTable, type Column } from "../components/DataTable";

const ROLE_TONE: Record<Role, "danger" | "info" | "neutral"> = {
  admin: "danger",
  analyst: "info",
  viewer: "neutral",
};

const columns: Column<UserOut>[] = [
  {
    key: "username",
    header: "Username",
    render: (u) => u.username,
    sortValue: (u) => u.username,
    searchText: (u) => u.username,
    sortable: true,
  },
  {
    key: "role",
    header: "Role",
    render: (u) => <Badge tone={ROLE_TONE[u.role]}>{u.role}</Badge>,
    sortValue: (u) => u.role,
    searchText: (u) => u.role,
    sortable: true,
  },
  {
    key: "email",
    header: "Email",
    render: (u) => u.email ?? "—",
    searchText: (u) => u.email ?? "",
  },
  {
    key: "is_active",
    header: "Status",
    render: (u) => (
      <Badge tone={u.is_active ? "success" : "neutral"}>{u.is_active ? "active" : "disabled"}</Badge>
    ),
    sortValue: (u) => String(u.is_active),
    searchText: (u) => (u.is_active ? "active" : "disabled"),
    sortable: true,
  },
  {
    key: "permissions",
    header: "Permissions",
    render: (u) => <span className="muted small">{u.permissions.join(", ")}</span>,
    searchText: (u) => u.permissions.join(" "),
  },
];

export function Users() {
  const users = useApi(() => api.listUsers(200, 0), []);
  const [showCreate, setShowCreate] = useState(false);

  return (
    <div>
      <PageHeader
        title="User Management"
        subtitle="Create and review platform accounts and their roles (admin only)."
        actions={
          <Button onClick={() => setShowCreate((v) => !v)}>
            {showCreate ? "Close" : "New user"}
          </Button>
        }
      />

      {showCreate && (
        <Card title="Create user">
          <CreateUserForm
            onCreated={() => {
              setShowCreate(false);
              users.reload();
            }}
          />
        </Card>
      )}

      <Card>
        {users.loading && !users.data && <Spinner />}
        {users.error && <ErrorState message={users.error} onRetry={users.reload} />}
        {users.data && (
          <DataTable
            columns={columns}
            rows={users.data.items}
            rowKey={(u) => u.id}
            searchPlaceholder="Search users…"
            emptyTitle="No users"
            caption="Platform users"
          />
        )}
      </Card>
    </div>
  );
}

function CreateUserForm({ onCreated }: { onCreated: () => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await api.createUser({ username, password, role });
      onCreated();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Create failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="inline-form" onSubmit={submit}>
      <label className="field">
        <span>Username</span>
        <input value={username} onChange={(e) => setUsername(e.target.value)} required minLength={3} />
      </label>
      <label className="field">
        <span>Password (min 12 chars)</span>
        <input
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
          minLength={12}
          autoComplete="new-password"
        />
      </label>
      <label className="field">
        <span>Role</span>
        <select value={role} onChange={(e) => setRole(e.target.value as Role)}>
          <option value="viewer">viewer</option>
          <option value="analyst">analyst</option>
          <option value="admin">admin</option>
        </select>
      </label>
      {error && (
        <div className="form-error" role="alert">
          {error}
        </div>
      )}
      <Button type="submit" disabled={busy}>
        {busy ? "Creating…" : "Create user"}
      </Button>
    </form>
  );
}
