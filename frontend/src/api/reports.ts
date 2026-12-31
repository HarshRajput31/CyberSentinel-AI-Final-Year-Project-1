// Typed client for the reporting & validation API (Phase 10).
import { request } from "./http";

export interface ScorecardItem {
  target: string; threshold: string; actual: string; met: boolean; note?: string;
}
export interface Control {
  control: string; category: string; status: string; evidence: string; security: boolean; severity: string;
}
export interface ReleaseGate {
  release_status: "cleared" | "blocked";
  blockers: { control: string; severity: string }[];
  caveats: { control: string; evidence: string }[];
  note: string;
  open_critical_synthetic_alerts: number;
}
export interface PlatformReport {
  report_id: string;
  title: string;
  generated_at: string;
  synthetic: boolean;
  executive_summary: string;
  release: ReleaseGate;
  mvp_scorecard: { items: ScorecardItem[]; met: number; total: number; all_met: boolean };
  security_posture: {
    overall_posture: number; grade: string;
    labs: Record<string, { title: string; posture_score: number | null; posture_grade: string | null }>;
    siem: { score: number | null; grade: string | null };
  };
  validation_matrix: { controls: Control[]; by_status: Record<string, number>; total: number };
  attack_coverage: { tactics_covered: string[]; tactic_coverage_pct: number; techniques_with_rules: number; enabled_rule_count: number };
  severity_classification: Record<string, number>;
  remediation_priorities: { priority: string; item: string; action: string }[];
}

export interface ReportRun {
  id: string; report_type: string; title: string; params: Record<string, unknown>;
  severity_counts: Record<string, number>; release_status: string; md_path: string; json_path: string;
  created_by: string | null; created_at: string;
}

function qs(p: Record<string, string | number | undefined>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(p)) if (v !== undefined && v !== "") u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : "";
}

export const reports = {
  validation: () => request<PlatformReport>("/reports/validation"),
  lab: (lab: string) => request<Record<string, unknown>>(`/reports/labs/${lab}`),
  agent: (agentId: string) => request<Record<string, unknown>>(`/reports/agents/${agentId}`),
  runs: (p: Record<string, string | number | undefined> = {}) => request<ReportRun[]>(`/reports/runs${qs(p)}`),
  generate: (reportType: string, extra: Record<string, string> = {}) =>
    request<Record<string, unknown>>("/reports/generate", {
      method: "POST", body: JSON.stringify({ report_type: reportType, ...extra }),
    }),
  export: (runId: string, fmt: "md" | "json") =>
    request<{ report_id: string; format: string; filename: string; content: string }>(
      `/reports/runs/${runId}/export${qs({ fmt })}`),
};
