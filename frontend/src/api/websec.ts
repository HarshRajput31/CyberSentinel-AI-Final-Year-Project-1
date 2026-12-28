// Typed client for the SVC-WEBSEC API surface (L2 / Phase 04).
import { request } from "./http";
import type { Severity } from "./siem";

export interface ScanRun {
  id: string;
  label: string;
  profile_name: string;
  started_at: string;
  finished_at: string | null;
  transaction_count: number;
  endpoint_count: number;
  finding_count: number;
  findings_by_severity: Record<string, number>;
  posture_score: number;
  posture_grade: string;
  metrics: {
    headers?: { score: number; grade: string };
    tls?: { score: number; grade: string };
    masking_pass_rate?: number;
    waf?: {
      total_decisions: number;
      by_decision: Record<string, number>;
      block_rate_pct: number;
      blocks_by_attack_type: Record<string, number>;
      effectiveness: {
        true_positive: number;
        false_positive: number;
        false_negative: number;
        true_negative: number;
        precision: number | null;
        recall: number | null;
        false_positive_rate: number | null;
      };
      note: string;
    };
    errors?: {
      total_requests: number;
      count_4xx: number;
      count_5xx: number;
      error_rate_pct: number;
      server_error_rate_pct: number;
      top_error_endpoints: { endpoint: string; hits: number; e4xx: number; e5xx: number; error_rate_pct: number }[];
    };
    posture?: { components: Record<string, number>; method: string };
  };
}

export interface ScanRunList {
  items: ScanRun[];
  total: number;
}

export interface WebFinding {
  id: string;
  finding_type: string;
  severity: Severity;
  title: string;
  description: string;
  target: string;
  url: string | null;
  recommendation: string;
  owasp: string;
  evidence: Record<string, unknown>;
  finding_key: string;
  created_at: string;
}

export interface WebEndpoint {
  id: string;
  method: string;
  path: string;
  auth_required: boolean;
  sensitive: boolean;
  hits: number;
  error_count: number;
  statuses: Record<string, number>;
  first_seen: string | null;
  last_seen: string | null;
}

export interface MaskingResult {
  id: string;
  case_id: string;
  field: string;
  should_mask: boolean;
  leaked: boolean;
  masked_present: boolean;
  passed: boolean;
}

export interface RemediationItem {
  id: string;
  finding_key: string;
  finding_type: string;
  severity: Severity;
  title: string;
  target: string;
  status: string;
  owner: string | null;
  notes: string;
  opened_at: string;
  updated_at: string;
}

export interface RemediationList {
  items: RemediationItem[];
  total: number;
  by_status: Record<string, number>;
}

export interface Dashboard {
  has_data: boolean;
  run?: ScanRun;
  remediation_by_status?: Record<string, number>;
}

function qs(params: Record<string, string | number | boolean | undefined>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : "";
}

export const websec = {
  dashboard: () => request<Dashboard>("/websec/dashboard"),
  runs: (limit = 50) => request<ScanRunList>(`/websec/runs${qs({ limit })}`),
  run: (id: string) => request<ScanRun>(`/websec/runs/${id}`),
  findings: (scanId: string, p: Record<string, string | undefined> = {}) =>
    request<WebFinding[]>(`/websec/runs/${scanId}/findings${qs(p)}`),
  endpoints: (scanId: string) => request<WebEndpoint[]>(`/websec/runs/${scanId}/endpoints`),
  masking: (scanId: string) => request<MaskingResult[]>(`/websec/runs/${scanId}/masking`),
  remediation: (status?: string) => request<RemediationList>(`/websec/remediation${qs({ status })}`),
  updateRemediation: (id: string, body: Record<string, unknown>) =>
    request<RemediationItem>(`/websec/remediation/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  compare: (baselineId: string, candidateId: string) =>
    request<Record<string, unknown>>(`/websec/compare${qs({ baseline_id: baselineId, candidate_id: candidateId })}`),
  scan: (variant: "baseline" | "remediated", scale = 1.0) =>
    request<Record<string, unknown>>("/websec/scan", {
      method: "POST",
      body: JSON.stringify({ variant, scale, forward_siem: true }),
    }),
};
