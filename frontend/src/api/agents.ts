// Typed client for the AI agents A1–A6 (Phase 09B).
import { request } from "./http";

export interface AgentInfo {
  agent_id: string;
  name: string;
  domain: string;
  version: string;
  status: string;
}

export interface AgentFinding {
  id: string;
  agent_id: string;
  item_type: string;
  item_ref: string;
  verdict: "malicious" | "suspicious" | "benign";
  confidence: number;
  suggested_severity: string;
  features: Record<string, unknown>;
  rationale: string;
  recommended_action: string;
  evidence: Record<string, unknown>[];
  model_meta: Record<string, unknown>;
  created_at: string;
}

export interface Correlation {
  entity: string;
  agents: string[];
  finding_count: number;
  items: { agent: string; verdict: string; item_ref: string; title: string }[];
}

export interface SweepSummary {
  agent_run_id: string;
  mode: string;
  agents_dispatched: string[];
  finding_count: number;
  by_agent: Record<string, number>;
  by_verdict: Record<string, number>;
  by_severity: Record<string, number>;
  correlation_count: number;
  correlations: Correlation[];
  top_findings: Record<string, unknown>[];
  per_agent: { agent_id: string; ok: boolean; findings: number; elapsed_s: number; timed_out: boolean; error: string | null }[];
  errors: { agent_id: string; error: string }[];
  summary: string;
}

export interface AgentRun {
  id: string;
  mode: string;
  agents: string[];
  finding_count: number;
  by_agent: Record<string, number>;
  by_verdict: Record<string, number>;
  correlation_count: number;
  errors: unknown[];
  summary: string;
  details: Record<string, unknown>;
  created_at: string;
}

function qs(params: Record<string, string | number | undefined>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : "";
}

export const agents = {
  roster: () => request<AgentInfo[]>("/agents"),
  findings: (p: Record<string, string | number | undefined> = {}) =>
    request<AgentFinding[]>(`/agents/findings${qs(p)}`),
  runs: (limit = 25) => request<AgentRun[]>(`/agents/runs${qs({ limit })}`),
  analyze: (agentId: string, variant?: string) =>
    request<{ agent_id: string; ok: boolean; findings: AgentFinding[]; error: string | null }>(
      `/agents/${agentId}/analyze`, { method: "POST", body: JSON.stringify({ variant }) }),
  sweep: () => request<SweepSummary>("/agents/commander/sweep", { method: "POST", body: JSON.stringify({}) }),
};
