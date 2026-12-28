// Core (auth/users/audit/platform) API client. SIEM lives in ./siem.
import { request } from "./http";

export { setAuthToken, ApiError, health } from "./http";

export type Role = "admin" | "analyst" | "viewer";

export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  role: Role;
  expires_in: number;
}

export interface Me {
  id: string;
  username: string;
  email: string | null;
  role: Role;
  is_active: boolean;
  permissions: string[];
}

export interface UserOut extends Me {}

export interface UserListOut {
  items: UserOut[];
  total: number;
}

export interface ResourceUsage {
  cpu_percent: number;
  cpu_count: number;
  load_avg_1m: number | null;
  mem_total_mb: number;
  mem_used_mb: number;
  mem_available_mb: number;
  mem_percent: number;
  disk_total_gb: number;
  disk_used_gb: number;
  disk_free_gb: number;
  disk_percent: number;
}

export interface PlatformStatus {
  status: string;
  resources: ResourceUsage;
  budget: {
    active_profile: string;
    mem_budget_mb: number;
    mem_used_mb: number;
    within_budget: boolean;
    notes: string[];
  };
}

export interface AuditEntry {
  id: string;
  actor_id: string | null;
  actor_label: string;
  action: string;
  outcome: string;
  target: string | null;
  source_ip: string | null;
  detail: Record<string, unknown>;
  created_at: string;
}

export interface AuditListOut {
  items: AuditEntry[];
  total: number;
}

export const api = {
  login: (username: string, password: string) =>
    request<TokenResponse>("/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }),
  me: () => request<Me>("/auth/me"),
  logout: () => request<void>("/auth/logout", { method: "POST" }),

  platformStatus: () => request<PlatformStatus>("/platform/status"),

  listUsers: (limit = 50, offset = 0) => request<UserListOut>(`/users?limit=${limit}&offset=${offset}`),
  createUser: (body: { username: string; password: string; role: Role; email?: string | null }) =>
    request<UserOut>("/users", { method: "POST", body: JSON.stringify(body) }),
  updateUser: (id: string, body: Record<string, unknown>) =>
    request<UserOut>(`/users/${id}`, { method: "PATCH", body: JSON.stringify(body) }),

  listAudit: (limit = 100, offset = 0) => request<AuditListOut>(`/audit?limit=${limit}&offset=${offset}`),
};
