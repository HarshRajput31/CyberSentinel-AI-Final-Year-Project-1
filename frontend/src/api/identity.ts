// Typed client for the SVC-IDENTITY API surface (L1 / Phase 05).
import { request } from "./http";
import type { Severity } from "./siem";

export interface IdentityScanRun {
  id: string;
  label: string;
  domain_name: string;
  started_at: string;
  finished_at: string | null;
  user_count: number;
  group_count: number;
  finding_count: number;
  findings_by_severity: Record<string, number>;
  posture_score: number;
  posture_grade: string;
  metrics: {
    inventory?: { users: number; groups: number; enabled_users: number; privileged_users: number; service_accounts: number };
    authentication?: {
      total_events: number; logon_success: number; logon_failure: number;
      ntlm: number; kerberos: number; rc4_tickets: number; lockouts: number;
    };
    password_policy_score?: number;
    gpo_score?: number;
    posture?: { components: Record<string, number>; method: string };
    account_risk?: { account: string; privileged: boolean; risk_score: number; band: string; factors: string[] }[];
  };
}

export interface IdentityScanRunList {
  items: IdentityScanRun[];
  total: number;
}

export interface AdUser {
  id: string;
  sam: string;
  display_name: string;
  enabled: boolean;
  groups: string[];
  admin_count: boolean;
  privileged: boolean;
  pwd_last_set: string | null;
  pwd_never_expires: boolean;
  last_logon: string | null;
  is_service_account: boolean;
  spn: string | null;
  risk_score: number;
  risk_band: string;
}

export interface AdGroup {
  id: string;
  name: string;
  privileged: boolean;
  members: string[];
  member_groups: string[];
  member_count: number;
}

export interface IdentityFinding {
  id: string;
  finding_type: string;
  severity: Severity;
  title: string;
  description: string;
  target: string;
  recommendation: string;
  attack_tactic: string;
  attack_technique: string;
  evidence: Record<string, unknown>;
  finding_key: string;
  created_at: string;
}

export interface IdentityRemediationItem {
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

export interface IdentityRemediationList {
  items: IdentityRemediationItem[];
  total: number;
  by_status: Record<string, number>;
}

export interface IdentityDashboard {
  has_data: boolean;
  run?: IdentityScanRun;
  remediation_by_status?: Record<string, number>;
}

function qs(params: Record<string, string | number | boolean | undefined>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : "";
}

export const identity = {
  dashboard: () => request<IdentityDashboard>("/identity/dashboard"),
  runs: (limit = 50) => request<IdentityScanRunList>(`/identity/runs${qs({ limit })}`),
  users: (scanId: string, privilegedOnly = false) =>
    request<AdUser[]>(`/identity/runs/${scanId}/users${qs({ privileged_only: privilegedOnly })}`),
  groups: (scanId: string) => request<AdGroup[]>(`/identity/runs/${scanId}/groups`),
  findings: (scanId: string, p: Record<string, string | undefined> = {}) =>
    request<IdentityFinding[]>(`/identity/runs/${scanId}/findings${qs(p)}`),
  timeline: (scanId: string, entity: string) =>
    request<{ entity: string; timeline: Record<string, unknown>[] }>(
      `/identity/runs/${scanId}/timeline${qs({ entity })}`,
    ),
  remediation: (status?: string) => request<IdentityRemediationList>(`/identity/remediation${qs({ status })}`),
  compare: (baselineId: string, candidateId: string) =>
    request<Record<string, unknown>>(`/identity/compare${qs({ baseline_id: baselineId, candidate_id: candidateId })}`),
  scan: (variant: "baseline" | "hardened", scale = 1.0) =>
    request<Record<string, unknown>>("/identity/scan", {
      method: "POST",
      body: JSON.stringify({ variant, scale, forward_siem: true }),
    }),
};
