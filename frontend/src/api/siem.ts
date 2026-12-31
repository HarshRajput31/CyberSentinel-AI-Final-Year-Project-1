// Typed client for the SVC-SIEM API surface (Phase 03).
import { request } from "./http";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface EventRow {
  id: string;
  event_time: string;
  ingested_at: string;
  data_classification: "live" | "synthetic";
  collector: string;
  source_type: string;
  category: string;
  action: string;
  outcome: string;
  host: string | null;
  user: string | null;
  source_ip: string | null;
  dest_ip: string | null;
  dest_port: number | null;
  url: string | null;
  domain: string | null;
  process: string | null;
  message: string;
  labels: Record<string, unknown>;
}

export interface EventSearch {
  items: EventRow[];
  total: number;
  limit: number;
  offset: number;
}

export interface AlertRow {
  id: string;
  rule_slug: string;
  event_id: string;
  title: string;
  severity: Severity;
  status: string;
  attack_tactic: string | null;
  attack_technique: string | null;
  event_time: string;
  host: string | null;
  user: string | null;
  source_ip: string | null;
  matched: Record<string, unknown>;
  incident_id: string | null;
  created_at: string;
}

export interface AlertList {
  items: AlertRow[];
  total: number;
}

export interface IncidentRow {
  id: string;
  seq: number;
  title: string;
  severity: Severity;
  status: string;
  assignee_id: string | null;
  correlation_key: string | null;
  attack_techniques: string[];
  summary: string;
  alert_count: number;
  first_seen: string | null;
  last_seen: string | null;
  opened_at: string;
  closed_at: string | null;
}

export interface IncidentList {
  items: IncidentRow[];
  total: number;
}

export interface CaseNote {
  id: string;
  incident_id: string;
  author_label: string;
  body: string;
  created_at: string;
}

export interface TimelineEntry {
  time: string;
  alert_id: string;
  rule: string;
  severity: Severity;
  technique: string | null;
  event_id: string;
  message: string;
  source_type: string | null;
}

export interface IncidentDetail {
  incident: IncidentRow;
  alerts: AlertRow[];
  notes: CaseNote[];
  timeline: TimelineEntry[];
}

export interface RuleRow {
  id: string;
  rule_id: string;
  title: string;
  description: string;
  source: string;
  severity: Severity;
  enabled: boolean;
  attack_tactic: string | null;
  attack_technique: string | null;
  logsource: Record<string, unknown>;
  detection: Record<string, unknown>;
  false_positives: string;
}

export interface RuleList {
  items: RuleRow[];
  total: number;
}

export interface SiemStats {
  events: number;
  alerts: number;
  alerts_by_severity: Record<string, number>;
  new_alerts: number;
  open_incidents: number;
  enabled_rules: number;
}

export interface Coverage {
  techniques: { technique: string; tactic: string | null; rule_count: number; alert_count: number }[];
  techniques_with_rules: number;
  tactics_covered: string[];
  tactics_target: string[];
  tactic_coverage_pct: number;
  enabled_rule_count: number;
}

export interface Posture {
  score: number;
  grade: string;
  method: string;
  coverage: Coverage;
  open_incidents: number;
  critical_high_incidents: number;
  open_alerts: number;
  total_events: number;
}

function qs(params: Record<string, string | number | boolean | undefined>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : "";
}

export const siem = {
  events: (p: Record<string, string | number | undefined>) =>
    request<EventSearch>(`/events${qs(p)}`),
  facets: () => request<{ total: number; by_source: Record<string, number>; by_category: Record<string, number> }>("/events/facets"),
  alerts: (p: Record<string, string | number | boolean | undefined>) =>
    request<AlertList>(`/alerts${qs(p)}`),
  updateAlert: (id: string, status: string) =>
    request<AlertRow>(`/alerts/${id}`, { method: "PATCH", body: JSON.stringify({ status }) }),
  incidents: (p: Record<string, string | number | undefined>) =>
    request<IncidentList>(`/incidents${qs(p)}`),
  incident: (id: string) => request<IncidentDetail>(`/incidents/${id}`),
  updateIncident: (id: string, body: Record<string, unknown>) =>
    request<IncidentRow>(`/incidents/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  addNote: (id: string, note: string) =>
    request<CaseNote>(`/incidents/${id}/notes`, { method: "POST", body: JSON.stringify({ body: note }) }),
  rules: (p: Record<string, string | number | boolean | undefined> = {}) =>
    request<RuleList>(`/rules${qs(p)}`),
  toggleRule: (uuid: string, enabled: boolean) =>
    request<RuleRow>(`/rules/${uuid}/toggle`, { method: "PATCH", body: JSON.stringify({ enabled }) }),
  stats: () => request<SiemStats>("/siem/stats"),
  coverage: () => request<Coverage>("/siem/coverage"),
  posture: () => request<Posture>("/siem/posture"),
  ioc: (type: string, value: string) => request<Record<string, unknown>>(`/siem/ioc${qs({ type, value })}`),
  generate: (scale: number) =>
    request<Record<string, unknown>>("/siem/generate", { method: "POST", body: JSON.stringify({ scale }) }),
};
