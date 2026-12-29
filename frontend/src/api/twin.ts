// Typed client for the SVC-TWIN API surface (Enterprise Digital Twin / Phase 08).
import { request } from "./http";

export interface TwinOverview {
  synthetic: boolean;
  name: string;
  domain: string;
  seeded: boolean;
  counts: { employees: number; assets: number; admins: number; policies: number };
  departments: string[];
  assets_by_classification: Record<string, number>;
  assets_by_type: Record<string, number>;
  scenarios_available: number;
  scenario_runs: number;
}

export interface TwinEmployee {
  emp_id: string;
  first_name: string;
  last_name: string;
  username: string;
  upn: string;
  email: string;
  department: string;
  title: string;
  workstation: string;
  manager_id: string | null;
  is_privileged: boolean;
}

export interface TwinAsset {
  asset_id: string;
  name: string;
  asset_type: string;
  classification: string;
  segment: string;
  ip: string | null;
  os_or_service: string;
  owner_emp_id: string | null;
  description: string;
}

export interface TwinPolicy {
  policy_id: string;
  name: string;
  category: string;
  statement: string;
}

export interface TwinScenario {
  scenario_id: string;
  name: string;
  description: string;
  attack_techniques: string[];
  entities: Record<string, unknown>;
  source_types: string[];
  event_count: number;
  lab_scans: string[];
}

export interface TwinScenarioRun {
  id: string;
  scenario_id: string;
  scenario_name: string;
  mode: string;
  event_count: number;
  alert_count: number;
  incident_count: number;
  primary_incident_id: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface UnifiedIncident {
  has_incident: boolean;
  incident_id?: string;
  key?: string;
  title?: string;
  severity?: string;
  correlation_key?: string;
  alert_count?: number;
  sources?: Record<string, number>;
  attack_techniques?: string[];
}

export interface ReplaySummary {
  scenario_run_id: string;
  scenario_id: string;
  scenario_name: string;
  mode: string;
  events_injected: number;
  alerts: number;
  incidents: number;
  primary_incident_id: string | null;
  sources: string[];
  attack_techniques: string[];
  lab_runs: Record<string, unknown>;
}

function qs(params: Record<string, string | number | undefined>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : "";
}

export const twin = {
  overview: () => request<TwinOverview>("/twin/overview"),
  employees: (p: Record<string, string | number | undefined> = {}) =>
    request<TwinEmployee[]>(`/twin/employees${qs(p)}`),
  assets: (p: Record<string, string | number | undefined> = {}) => request<TwinAsset[]>(`/twin/assets${qs(p)}`),
  policies: () => request<TwinPolicy[]>("/twin/policies"),
  graph: () => request<{ node_count: number; edge_count: number; nodes: unknown[]; edges: unknown[] }>("/twin/graph"),
  scenarios: () => request<TwinScenario[]>("/twin/scenarios"),
  scenarioRuns: (limit = 50) => request<TwinScenarioRun[]>(`/twin/scenario-runs${qs({ limit })}`),
  scenarioRun: (id: string) =>
    request<{ run: TwinScenarioRun; unified_incident: UnifiedIncident }>(`/twin/scenario-runs/${id}`),
  seed: () => request<{ seeded: boolean; counts: Record<string, number> }>("/twin/seed", {
    method: "POST", body: JSON.stringify({}),
  }),
  replay: (scenarioId: string, mode: "events" | "full" = "events") =>
    request<ReplaySummary>(`/twin/scenarios/${scenarioId}/replay`, {
      method: "POST", body: JSON.stringify({ mode }),
    }),
  reset: () => request<{ reset: boolean; deleted: Record<string, number> }>("/twin/reset", { method: "POST" }),
};
