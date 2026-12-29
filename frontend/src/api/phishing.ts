// Typed client for the SVC-PHISH API surface (L4 / Phase 06).
import { request } from "./http";
import type { Severity } from "./siem";

export interface ModelMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  roc_auc: number | null;
  false_positive_rate: number;
  false_negative_rate: number;
  threshold?: number;
  confusion_matrix?: { tn: number; fp: number; fn: number; tp: number };
  train_seconds?: number;
  infer_ms_per_msg?: number;
}

export interface PhishScanRun {
  id: string;
  label: string;
  dataset_name: string;
  started_at: string;
  finished_at: string | null;
  message_count: number;
  train_count: number;
  test_count: number;
  finding_count: number;
  findings_by_severity: Record<string, number>;
  best_model: string;
  posture_score: number;
  posture_grade: string;
  metrics: {
    dataset_quality?: {
      total: number; phishing: number; legit: number; minority_fraction: number;
      duplicate_count: number; duplicate_rate: number;
    };
    leaderboard?: Record<string, ModelMetrics>;
    classifier_of_record?: string;
    best_by_f1?: string;
    threshold?: number;
    posture?: { components: Record<string, number>; method: string };
  };
}

export interface PhishScanRunList {
  items: PhishScanRun[];
  total: number;
}

export interface PhishMessage {
  id: string;
  msg_id: string;
  label_true: string;
  label_pred: string;
  score: number;
  subject: string;
  sender: string;
  sender_domain: string;
  spf: string;
  dkim: string;
  dmarc: string;
  url_count: number;
  has_dangerous_attachment: boolean;
  in_test: boolean;
  top_features: { feature: string; weight: number }[] | Record<string, unknown>;
}

export interface PhishModelVersion {
  id: string;
  scan_run_id: string | null;
  version_label: string;
  algorithm: string;
  dataset_hash: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  roc_auc: number | null;
  false_positive_rate: number;
  false_negative_rate: number;
  train_seconds: number;
  infer_ms_per_msg: number;
  created_at: string;
}

export interface PhishFinding {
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

export interface PhishRemediationList {
  items: unknown[];
  total: number;
  by_status: Record<string, number>;
}

export interface PhishDashboard {
  has_data: boolean;
  run?: PhishScanRun;
  remediation_by_status?: Record<string, number>;
  monitoring?: {
    has_baseline: boolean;
    latest?: string;
    previous?: string;
    delta?: Record<string, number | null>;
    regressed?: boolean;
  };
}

function qs(params: Record<string, string | number | boolean | undefined>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : "";
}

export const phishing = {
  dashboard: () => request<PhishDashboard>("/phishing/dashboard"),
  runs: (limit = 50) => request<PhishScanRunList>(`/phishing/runs${qs({ limit })}`),
  messages: (scanId: string, p: Record<string, string | number | boolean | undefined> = {}) =>
    request<PhishMessage[]>(`/phishing/runs/${scanId}/messages${qs(p)}`),
  findings: (scanId: string, p: Record<string, string | undefined> = {}) =>
    request<PhishFinding[]>(`/phishing/runs/${scanId}/findings${qs(p)}`),
  models: (limit = 50) => request<PhishModelVersion[]>(`/phishing/models${qs({ limit })}`),
  remediation: (status?: string) => request<PhishRemediationList>(`/phishing/remediation${qs({ status })}`),
  compare: (baselineId: string, candidateId: string) =>
    request<Record<string, unknown>>(`/phishing/compare${qs({ baseline_id: baselineId, candidate_id: candidateId })}`),
  scan: (variant: "baseline" | "tuned", scale = 1.0) =>
    request<Record<string, unknown>>("/phishing/scan", {
      method: "POST",
      body: JSON.stringify({ variant, scale, forward_siem: true }),
    }),
  awareness: (template?: string) =>
    request<Record<string, unknown>>("/phishing/awareness", {
      method: "POST",
      body: JSON.stringify({ template }),
    }),
};
