// Typed client for the A4 SOC agent + SVC-LLM gateway (Phase 09).
import { request } from "./http";

export interface GatewayStatus {
  backend: "offline" | "anthropic";
  enabled: boolean;
  key_present: boolean;
  active: boolean;
  model: string;
  redaction: boolean;
  max_prompt_chars: number;
  note: string;
}

export interface AgentFinding {
  id: string;
  agent_id: string;
  item_type: string;
  item_ref: string;
  alert_id: string | null;
  incident_id: string | null;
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

export interface TriageBatchSummary {
  triaged: number;
  by_verdict: Record<string, number>;
  gateway: string;
}

function qs(params: Record<string, string | number | undefined>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : "";
}

export const soc = {
  gateway: () => request<GatewayStatus>("/soc/gateway"),
  findings: (p: Record<string, string | number | undefined> = {}) =>
    request<AgentFinding[]>(`/soc/findings${qs(p)}`),
  triage: (alertId: string) =>
    request<AgentFinding>("/soc/triage", { method: "POST", body: JSON.stringify({ alert_id: alertId }) }),
  triageBatch: (limit = 25) =>
    request<TriageBatchSummary>("/soc/triage-batch", { method: "POST", body: JSON.stringify({ limit }) }),
};
